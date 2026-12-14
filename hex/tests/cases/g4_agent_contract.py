"""G4 -- the agent/gadget contract that this session's failures taught.

EVERY item here corresponds to a MEASURED failure on 2026-12-04.  The
common theme is that all of them presented on the HOST as the SAME
thing:

    frida.TransportError: the connection is closed

and told the host nothing at all.  The guest's logcat was the only
place the truth appeared.  So these items exist to make the failures
LOUD on the host, before a guest round trip is even attempted.

The failures:

  1. The agent had a NESTED block comment (`/* DECRYPT */` inside a
     block comment).  JavaScript has no nested comments, so the guest
     rejected it with
         F Frida : Failed to start: Script(line 18): SyntaxError
     and the host saw only "the connection closed".
     -> the agent must PARSE, checked on the host with `node --check`.

  2. `EVP_CipherUpdate(ctx, out, outl, in, inl)` takes `outl` as an
     `int *`.  Reading the argument slot yields the ADDRESS, not the
     length, so the length guard rejected it and the plaintext was
     never captured.
     -> the agent must read the length through the pointer.

  3. The guest's ART is slow enough under TCG that the driver reached
     `main` ~3.5 min after the process start, while the agent dumped
     the capture exactly ONCE, 60 s after loading.  The capture file
     was therefore written BEFORE any crypto happened, and never
     again: the hooks had fired and nobody wrote the result down.
     -> the agent must dump REPEATEDLY.

  4. The gadget's config `interaction.type` must be `script` for a
     sandbox.  With `listen` the client can attach, but
     `create_script()`/`script.load()` always ends with the gadget
     closing the connection -- even for `console.log('x')`.
     -> the config the platform uses must be `script` + `qjs`.

  5. A readiness PROBE consumes the gadget's single-client slot.  With
     a probe in front of the attach, every attach failed; without it,
     the attach succeeded on the first try.
     -> the gate must wait, not probe.

  6. One `adb shell` on this guest costs 30-80 s, so the number of
     guest round trips IS the cost of the run.
     -> the pipeline must batch its guest commands.
"""
import json
import os
import re
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import have, need, run, sample, work

U = sample("round4", "uncrackable")
AGENT = os.path.join(U, "agent_l1.js")
# MEASURED (2026-12-04): the memory-read layer lives in ONE shared module
# now, because the same value/pointer bug was found in TWO agents -- the
# layer had been duplicated.  These cases therefore inspect the MODULE for
# the read rules, and the AGENT for the hook rules.
MODULE = os.path.join(U, "g4_memread.js")
PIPELINE = os.path.join(U, "gadget_script_mode.py")
CONFIG = os.path.join(U, "frida-gadget.config")
EVIDENCE = os.path.join(U, "g4-frida-l1-evidence.txt")
GATE = os.path.join(U, "g4_gate.py")

STATIC_KEY_HEX = "8d127684cbc37c17616d806cf50473cc"
STATIC_SECRET = "I want to believe"


def register(item):
    item("g4.agent.parses", "G4 dynamic analysis",
         "the agent PARSES (the guest's syntax errors are silent on the host)",
         agent_parses)
    item("g4.agent.no.nested.comments", "G4 dynamic analysis",
         "the agent has no nested block comment (the measured cause of a "
         "silent guest-side SyntaxError)",
         agent_no_nested_comments)
    item("g4.agent.reads.outl.through.pointer", "G4 dynamic analysis",
         "the agent reads the output length through the int* (the measured "
         "reason the plaintext was never captured)",
         agent_reads_outl)
    item("g4.agent.dumps.repeatedly", "G4 dynamic analysis",
         "the agent dumps the capture repeatedly (the guest's ART is slower "
         "than a single timed dump)",
         agent_dumps_repeatedly)
    item("g4.gadget.config.is.script.mode", "G4 dynamic analysis",
         "the gadget runs in script interaction mode with the qjs runtime",
         gadget_config_is_script_mode)
    item("g4.pipeline.syntax.checks.the.agent", "G4 dynamic analysis",
         "the pipeline syntax-checks the agent on the HOST before pushing it",
         pipeline_syntax_checks)
    item("g4.pipeline.gate.does.not.probe", "G4 dynamic analysis",
         "the readiness gate does not probe the endpoint it gates",
         pipeline_gate_does_not_probe)
    item("g4.gate.is.applied.mechanically", "G4 dynamic analysis",
         "the G4 gate is applied MECHANICALLY to the capture, and it "
         "refuses a capture that cannot explain itself",
         gate_is_applied_mechanically)
    item("g4.agent.reads.are.bounds.checked", "G4 dynamic analysis",
         "every read in the agent is BOUNDS-CHECKED: an unchecked read in "
         "a hook is a native SIGSEGV that kills the process",
         agent_reads_are_bounds_checked)
    item("g4.pipeline.one.run.per.guest", "G4 dynamic analysis",
         "the pipeline refuses to start when another run is in flight "
         "(two runs on one guest destroy each other's evidence)",
         pipeline_one_run_per_guest)


# ---------------------------------------------------------------- agent

def _agent():
    return open(AGENT).read() if os.path.exists(AGENT) else ""


def agent_parses():
    if not have(AGENT):
        return False, "missing %s" % AGENT
    node = shutil.which("node") or shutil.which("nodejs")
    if not node:
        return False, ("no node on the host: the agent cannot be syntax "
                       "checked, and a syntax error in the guest is SILENT "
                       "(measured 2026-12-04)")
    rc, out = run([node, "--check", AGENT], timeout=120)
    lines = ["$ node --check %s" % AGENT, "rc=%d" % rc]
    if rc != 0:
        lines.append("--- stderr ---")
        lines.append(out[:3000])
        lines.append("VIOLATION: the agent does not parse.  The guest "
                     "will reject it with 'Failed to start: SyntaxError' "
                     "and the host will only see 'the connection is closed'.")
        return False, "\n".join(lines)
    lines.append("the agent parses")
    return True, "\n".join(lines)


def _comment_depth_problems(src):
    """The nested-block-comment problems in `src`, as a list of strings.

    JavaScript has four lexical contexts that hide a `/*` or a `*/` from a
    naive scan: a BLOCK comment, a LINE comment, a STRING literal, and a
    REGEX literal.  A checker that scans only code sees all four as code,
    and produces false failures.

    MEASURED (2026-12-10): the first version of this checker walked the
    line looking only for STRING literals, so it read the `*/` in the
    agent's own prose

        // 41 native hooks on libcrypto.so EVP_*/AES_* exports

    as a block-comment terminator and reported "line 1286 closes a block
    comment that was never opened" -- a FALSE FAILURE on an agent that
    `node --check` parses cleanly.  A checker that cannot tell a line
    comment from code is worse than no checker: it makes the real
    defect (the measured 2026-12-04 nested block comment) invisible
    behind a permanent red, and it stops the supervisor from ever
    accepting a G4 step.

    So the scan is a proper state machine over four contexts, and it is
    exercised below against crafted inputs -- both a CONTROL that MUST
    be detected and legal code that MUST NOT be.
    """
    problems = []
    depth = 0
    in_block = False
    in_line = False
    quote = None
    in_regex = False
    prev = ""          # the last significant character, for regex detection

    i = 0
    n = len(src)
    line = 1
    while i < n:
        ch = src[i]
        if ch == "\n":
            line += 1
            # A line comment ends with the line; a regex literal cannot
            # contain a raw newline, so it ends too.
            in_line = False
            in_regex = False
            i += 1
            continue
        if in_line:
            i += 1
            continue
        if in_block:
            if src.startswith("*/", i):
                in_block = False
                depth -= 1
                if depth < 0:
                    problems.append("line %d closes a block comment that was "
                                    "never opened" % line)
                    depth = 0
                i += 2
                continue
            # MEASURED (2026-12-04): the agent had `/* DECRYPT */`
            # INSIDE a block comment.  JavaScript has no nested block
            # comments, so the inner `*/` ENDS the outer one early and
            # the rest of the file is parsed as code.  The inner `/*` is
            # therefore the ROOT CAUSE and is reported here, even though
            # it does not open a second comment.
            if src.startswith("/*", i):
                problems.append("line %d opens a block comment inside "
                                "another one" % line)
                i += 2
                continue
            i += 1
            continue
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if in_regex:
            if ch == "\\":
                i += 2
                continue
            if ch == "[":
                # a character class: `/` inside it is not the end
                i += 1
                while i < n and src[i] != "]":
                    if src[i] == "\n":
                        line += 1
                    i += 1
                i += 1
                continue
            if ch == "/":
                in_regex = False
                prev = "/"
                i += 1
                continue
            i += 1
            continue

        # --- plain code ---
        if src.startswith("//", i):
            in_line = True
            i += 2
            continue
        if src.startswith("*/", i):
            # A block-comment terminator in PLAIN CODE closes a comment
            # that was never opened.  This is the mirror of the measured
            # 2026-12-04 fault: there, the terminator arrived early
            # from inside a comment; here it arrives with no comment
            # open at all.  Both are the same class of defect.
            problems.append("line %d closes a block comment that was "
                            "never opened" % line)
            i += 2
            continue
        if src.startswith("/*", i):
            depth += 1
            in_block = True
            i += 2
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            continue
        if ch == "/":
            # A `/` after something that can END an operand is division
            # or a comment; after anything else it starts a regex.
            if prev in ("", "(", ",", "=", ":", "[", ";", "!", "&", "|", "?",
                        "{", "}", "+", "-", "*", "%", "<", ">", "return"):
                in_regex = True
                prev = "/"
                i += 1
                continue
            # otherwise it is a division operator or the start of a
            # comment that was already handled above
            prev = "/"
            i += 1
            continue
        if not ch.isspace():
            prev = ch
        i += 1

    if depth != 0:
        problems.append("the file ends with %d unclosed block comment(s)" % depth)
    return problems


def agent_no_nested_comments():
    """A block comment inside a block comment ends the outer one early."""
    if not have(AGENT):
        return False, "missing %s" % AGENT
    src = _agent()
    problems = _comment_depth_problems(src)
    depth = 0
    for p in problems:
        if "unclosed block comment" in p:
            depth = int(p.split("%d")[1].split()[0]) if "%d" in p else 0
    lines = ["comment depth at EOF: %d" % depth]

    # ---- THE CONTROL: the checker must be ABLE TO FAIL --------------------
    #
    # A checker that cannot fail is not a check.  So the same scan is run
    # against crafted inputs that DO contain the defect, and each one
    # must be reported.  If this control is ever removed, the checker
    # could silently stop detecting nested comments -- which is exactly
    # the measured 2026-12-04 fault this case exists for.
    controls = [
        ("a nested block comment",
         "/* outer\n * /* DECRYPT */\n */\nvar x = 1;\n",
         "opens a block comment inside"),
        ("an unterminated block comment",
         "/* never closed\nvar x = 1;\n",
         "unclosed block comment"),
        ("a stray block-comment terminator",
         "var x = 1;\n*/\n",
         "closes a block comment that was never opened"),
    ]
    control_lines = []
    for what, sample_src, needle in controls:
        found = _comment_depth_problems(sample_src)
        if not any(needle in f for f in found):
            control_lines.append("CONTROL FAILED: %r was NOT detected -- the "
                                 "checker cannot fail" % what)
        else:
            control_lines.append("the control %r is detected" % what)
    if any(c.startswith("CONTROL FAILED") for c in control_lines):
        lines.extend(control_lines)
        return False, "\n".join(lines)
    lines.extend(control_lines)

    # ---- THE NON-CONTROLS: legal code must NOT be reported ---------------
    #
    # The `*/` inside a line comment is the measured false failure; a
    # `//` comment is not a block comment and must not be scanned.
    non_controls = [
        ("a `*/` inside a line comment",
         "// 41 native hooks on libcrypto.so EVP_*/AES_* exports\n"
         "var x = 1;\n"),
        ("a `/*` inside a line comment",
         "// see /* the notes */ for the measurement\nvar x = 1;\n"),
        ("a `*/` inside a string literal",
         "var s = 'a */ b';\nvar x = 1;\n"),
        ("a regex literal with a slash",
         "var re = /^([0-9a-f]+)-([0-9a-f]+)\\s+(\\S+)/;\nvar x = 1;\n"),
    ]
    for what, sample_src in non_controls:
        found = _comment_depth_problems(sample_src)
        if found:
            control_lines.append("FALSE FAILURE: %r was reported as %r -- "
                                 "legal code must not be flagged" % (what, found))
    if any(c.startswith("FALSE FAILURE") for c in control_lines):
        lines.extend(control_lines)
        return False, "\n".join(lines)

    if problems:
        lines.append("VIOLATION: %s" % problems)
        lines.append("JavaScript has NO nested comments.  This was the "
                     "measured cause of a guest-side SyntaxError that the "
                     "host could not see at all.")
        return False, "\n".join(lines)
    lines.append("no nested block comments")
    return True, "\n".join(lines)


def agent_reads_outl():
    """`outl` is an int* -- the length is at *outl.

    MEASURED (2026-12-04): this case used to REQUIRE `readPointer` inside
    `readOutLen`.  That was **wrong**, and it encoded the bug: reading
    the pointer yields the LENGTH as an integer, and treating that
    integer as another pointer is a DOUBLE DEREFERENCE -- so the check
    always failed and the function always returned 0.  That is why the
    EVP update/final path could never read a plaintext byte.

    The rule is now: the pointer is dereferenced ONCE, and the length is
    read AT it.
    """
    if not have(MODULE):
        return False, "missing %s" % MODULE
    msrc = open(MODULE, errors="replace").read()
    asrc = _agent()
    lines = []
    problems = []

    if "readOutLen" not in msrc:
        problems.append("the shared layer has no readOutLen() helper: the "
                        "output length is an int POINTER (EVP_CipherUpdate"
                        "(ctx, out, outl, in, inl)), and reading the "
                        "argument slot yields the ADDRESS, not the length")
    else:
        m = re.search(r"function readOutLen\s*\(([^)]*)\)\s*\{(.*?)\n\}",
                      msrc, re.S)
        if not m:
            problems.append("readOutLen() exists but its body could not be "
                            "found -- the check would have proved nothing")
        else:
            body = m.group(2)
            lines.append("readOutLen body: %s" % body.strip()[:300])
            if "readS32" not in body:
                problems.append("readOutLen() does not read an int (no "
                                "readS32)")
            # MEASURED: the DOUBLE dereference is the bug
            if "readPointer" in body:
                problems.append("readOutLen() dereferences the length "
                                "pointer TWICE (readPointer) -- it reads "
                                "the pointer, then treats the resulting "
                                "INTEGER as another pointer, so it always "
                                "returns 0 and the main capture path can "
                                "never read a plaintext byte")
            # and the pointer must be bounds-checked first
            if "isReadable" not in body:
                problems.append("readOutLen() does not bounds-check the "
                                "pointer before dereferencing it")

    # and the hooks must actually USE it
    for sym in ("EVP_CipherUpdate", "EVP_CipherFinal_ex"):
        if sym not in asrc:
            problems.append("%s is not hooked at all" % sym)
    if re.search(r"args\[2\]\.readS32\(\)", asrc):
        problems.append("the agent still reads args[2] as an int somewhere "
                        "-- that is the address, not the length")

    # MEASURED: the OUTPUT must be read on LEAVE, not on ENTER
    if "onLeave" not in asrc:
        problems.append("the agent has no onLeave -- an OUTPUT is written "
                        "BY THE CALLED FUNCTION, so reading it on entry "
                        "reads a stale buffer")

    if problems:
        lines.append("VIOLATION: %s" % problems)
        return False, "\n".join(lines)
    lines.append("the output length is read AT the pointer, exactly once")
    return True, "\n".join(lines)


def agent_dumps_repeatedly():
    if not have(AGENT):
        return False, "missing %s" % AGENT
    src = _agent()
    lines = []
    problems = []

    if not re.search(r"setInterval\s*\(", src):
        problems.append("the agent dumps the capture only ONCE: the guest's "
                        "ART is slow enough under TCG that the driver "
                        "reached main ~3.5 min after the start, so a "
                        "single 60 s dump records the result BEFORE the "
                        "crypto happens")
    else:
        lines.append("the agent dumps on an interval")

    # the dump must happen OUTSIDE the hooks (a timer, not an onEnter)
    hook_block = re.search(r"Interceptor\.attach\s*\(.*?onEnter\s*\(args\)\s*\{"
                           r"(.*?)\n\s{16}\}\s*\n", src, re.S)
    if hook_block and "dumpCapture(" in hook_block.group(1):
        problems.append("the capture is dumped inside the hook: a hook that "
                        "does I/O calls memcpy, which is itself hooked")

    if problems:
        lines.append("VIOLATION: %s" % problems)
        return False, "\n".join(lines)
    lines.append("the capture is dumped repeatedly and outside the hooks")
    return True, "\n".join(lines)


# ---------------------------------------------------------------- config

def gadget_config_is_script_mode():
    if not have(CONFIG):
        return False, "missing %s" % CONFIG
    raw = open(CONFIG).read().strip()
    lines = ["config file: %s" % raw]
    problems = []
    try:
        cfg = json.loads(raw)
    except ValueError as e:
        return False, "the config is not valid JSON: %s" % e
    inter = cfg.get("interaction", {})
    if inter.get("type") != "script":
        problems.append("interaction.type is %r, not 'script'.  With "
                        "'listen' the client can attach but "
                        "create_script()/script.load() always ends with the "
                        "gadget closing the connection -- measured, even "
                        "for a trivial console.log script."
                        % inter.get("type"))
    if not inter.get("path"):
        problems.append("interaction.path is not set: in script mode the "
                        "gadget loads the agent itself, so it needs the "
                        "path of the agent on the guest")
    if cfg.get("runtime") != "qjs":
        problems.append("runtime is %r, not 'qjs'.  'v8' makes the gadget "
                        "fail to come up at all (measured: the attach "
                        "never connects)."
                        % cfg.get("runtime"))
    if problems:
        lines.append("VIOLATION: %s" % problems)
        return False, "\n".join(lines)
    lines.append("the gadget runs the agent itself, in the qjs runtime")
    return True, "\n".join(lines)


# ---------------------------------------------------------------- pipeline

def _pipeline():
    return open(PIPELINE).read() if os.path.exists(PIPELINE) else ""


def pipeline_syntax_checks():
    if not have(PIPELINE):
        return False, "missing %s" % PIPELINE
    src = _pipeline()
    lines = []
    problems = []

    if "--check" not in src:
        problems.append("the pipeline never syntax-checks the agent: a "
                        "syntax error is SILENT on the host and cost hours "
                        "on 2026-12-04")
    else:
        lines.append("the pipeline syntax-checks the agent")

    # the check must be a real exit-code check, not a bare call
    if not re.search(r"returncode", src):
        problems.append("the pipeline runs `node --check` but never looks at "
                        "its exit code -- the check would pass on a broken "
                        "agent")

    if problems:
        lines.append("VIOLATION: %s" % problems)
        return False, "\n".join(lines)
    return True, "\n".join(lines)


def pipeline_gate_does_not_probe():
    if not have(PIPELINE):
        return False, "missing %s" % PIPELINE
    src = _pipeline()
    lines = []
    problems = []

    # a readiness probe opens a handshake -- which takes the gadget's
    # single-client slot from the client that needs it.
    if re.search(r"handshake_says_101|probe.*101|Sec-WebSocket-Key", src):
        problems.append("the pipeline opens a handshake to check readiness: "
                        "the gadget's listen socket accepts exactly ONE "
                        "client, so the probe takes the very slot the frida "
                        "client needs (measured: with the probe every "
                        "attach failed; without it the attach succeeded on "
                        "the first try)")
    else:
        lines.append("the pipeline does not probe the endpoint it gates")

    if problems:
        lines.append("VIOLATION: %s" % problems)
        return False, "\n".join(lines)
    lines.append("the gate waits instead of probing")
    return True, "\n".join(lines)


# ---------------------------------------------------------------- the gate

def gate_is_applied_mechanically():
    """The gate is a program, not a human's eye.

    MEASURED (2026-12-04): two whole runs were lost to the ambiguity of
    an empty capture -- one where the hooks never fired, and one where
    the capture point was in the WRONG LIBRARY.  Both looked the same
    from the host, so the gate has to be mechanical AND the capture has
    to be able to explain itself.
    """
    if not have(GATE):
        return False, "missing %s" % GATE
    src = open(GATE).read()
    lines = []
    problems = []

    # 1. the expected values must be the STATICALLY derived ones
    for value, what in ((STATIC_KEY_HEX, "the key"),
                        (STATIC_SECRET, "the secret")):
        if value not in src:
            problems.append("the gate does not know %s (%r): the gate "
                            "compares the capture against the values "
                            "derived STATICALLY in an earlier round -- "
                            "without them it would be checking the "
                            "capture against itself" % (what, value))
        else:
            lines.append("the gate knows %s" % what)

    # 2. the gate must check the capture's OWN verdict
    if "verdict" not in src:
        problems.append("the gate does not look at the capture's verdict: "
                        "a capture that says HOOKS-NEVER-FIRED must not "
                        "pass whatever bytes it happens to contain")
    else:
        lines.append("the gate checks the capture's verdict")

    # 3. the gate must fail, not pass, when there is no capture
    if not re.search(r"return 2", src):
        problems.append("the gate does not have a distinct 'no capture' "
                        "verdict: 'the gate cannot be applied' is NOT a "
                        "pass")
    else:
        lines.append("'no capture' is a distinct, non-pass verdict")

    # 4. the pipeline must actually CALL the gate
    psrc = _pipeline()
    if "g4_gate.py" not in psrc:
        problems.append("the pipeline never applies the gate: the gate "
                        "must run on every capture, not be left to a "
                        "human to remember")
    else:
        lines.append("the pipeline applies the gate")

    if problems:
        lines.append("VIOLATION: %s" % problems)
        return False, "\n".join(lines)
    lines.append("the gate is mechanical, and the capture must be able to "
                 "explain itself")
    return True, "\n".join(lines)


# ---------------------------------------------------------------- memory

def agent_reads_are_bounds_checked():
    """A hook must never be able to take the process down.

    MEASURED (2026-12-04): the eleventh attempt installed 13 hooks at
    offsets that were VERIFIED correct against the real libcrypto.so
    -- and produced an empty capture.  The guest's logcat said why:

        Fatal signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr
        0x7158111c in tid 4273 (gum-js-loop)  >>> app_process32 <<<
        eip e24b94e7                            <- inside frida-gadget.so

    The crash was on Frida's JavaScript thread -- the thread the hook
    callbacks run on -- with the crash PC inside the Interceptor's own
    machinery.  So a hook FIRED and died reading memory, and the
    process died with it, 13 minutes into a 20-minute run.

    A `try/catch` does NOT catch it: a fault inside Frida's memory-read
    machinery is a native SIGSEGV, not a JavaScript exception.

    So every read must be bounds-checked against the process's own
    memory map BEFORE it is attempted.
    """
    if not have(MODULE):
        return False, "missing %s" % MODULE
    src = open(MODULE, errors="replace").read()
    lines = []
    problems = []

    # 1. there must be a bounds-check helper
    if "findRangeByAddress" not in src:
        problems.append("the shared layer has no bounds check: Process."
                        "findRangeByAddress is the process's own map, and "
                        "reading an address without checking it against "
                        "that map is what SIGSEGV'd the eleventh run")
    else:
        lines.append("the layer checks addresses against the process map")

    # 2. and the byte reader must go through it
    m = re.search(r"function readBytes\s*\(([^)]*)\)\s*\{(.*?)\n\}", src, re.S)
    if not m:
        problems.append("readBytes() could not be found -- the check "
                        "would have proved nothing")
    else:
        body = m.group(2)
        lines.append("readBytes body: %s" % body.strip()[:200])
        if "isReadable" not in body:
            problems.append("readBytes() does not bounds-check: it reads "
                            "the bytes without asking whether the address "
                            "is mapped")
        if "readU8" not in body:
            problems.append("readBytes() does not read the bytes at all "
                            "-- the check would have proved nothing")

    # 3. the output-length reader must CHECK THE VALUE it read, because
    #    the value at `*outl` is not always a length -- for some code
    #    paths it is a POINTER into another structure.
    #
    #    MEASURED (2026-12-04): this check used to REQUIRE two
    #    `isReadable` calls in `readOutLen` -- i.e. it required the
    #    DOUBLE DEREFERENCE, which is the bug (read the pointer, get
    #    the length as an integer, then treat that integer as another
    #    pointer).  The correct way to "check the value" is to RANGE-CHECK
    #    the int read: a pointer is a large number, and a length is not.
    m = re.search(r"function readOutLen\s*\(([^)]*)\)\s*\{(.*?)\n\}", src,
                  re.S)
    if not m:
        problems.append("readOutLen() could not be found")
    else:
        body = m.group(2)
        if body.count("isReadable") < 1:
            problems.append("readOutLen() does not bounds-check the POINTER "
                            "before dereferencing it")
        elif "65536" not in body:
            problems.append("readOutLen() does not RANGE-CHECK the value it "
                            "read: the value at `*outl` is not always a "
                            "length -- for some code paths it is a POINTER "
                            "into another structure, and a POINTER is a "
                            "large number, so the range check is what "
                            "rejects it (NOT a second dereference, which "
                            "is the bug)")
        elif "readPointer" in body:
            problems.append("readOutLen() dereferences the length pointer "
                            "TWICE -- it reads the pointer, then treats "
                            "the resulting INTEGER as another pointer, so "
                            "it always returns 0 and the main capture path "
                            "can never read a plaintext byte (MEASURED)")
        else:
            lines.append("readOutLen() bounds-checks the pointer and "
                         "range-checks the value")

    # 4. NO unchecked read may remain: a direct readU8/readS32 that is
    #    not inside a checked helper is the fault itself.
    #    The rule is checked on the READ HELPERS, which is where every
    #    read in the agent goes through.
    for helper in ("readBytes", "readOutLen", "readCipherNid"):
        m = re.search(r"function %s\s*\(([^)]*)\)\s*\{(.*?)\n\}" % helper,
                      src, re.S)
        if not m:
            continue
        body = m.group(2)
        for read in ("readU8", "readS32", "readPointer"):
            if read in body and "isReadable" not in body:
                problems.append("%s() reads memory (%s) with no bounds "
                                "check" % (helper, read))

    if problems:
        lines.append("VIOLATION: %s" % problems)
        lines.append("MEASURED: the eleventh attempt crashed with "
                     "SIGSEGV in gum-js-loop, inside frida-gadget.so, "
                     "while the application's crypto was running.")
        return False, "\n".join(lines)
    lines.append("every read in the agent is bounds-checked")
    return True, "\n".join(lines)


def pipeline_one_run_per_guest():
    """One guest, one run.

    MEASURED (2026-12-04): two `gadget_script_mode.py` runs were
    hitting the guest at the same time.  The earlier one had pushed an
    OLD agent; the later one pushed the new one; the setup step `rm -f`s
    the capture and the GO file, so the two runs overwrote each other's
    artefacts.  The capture came back with no `verdict` field -- a field
    the agent had written since the previous hour -- and it took an
    hour of reading to work out that the guest was running the OLD
    agent.

    The guest is a single shared resource with single-slot semantics:
    the gadget's listen socket accepts exactly one client, and the
    capture file has one name.  Two concurrent runs silently destroy
    each other's evidence.
    """
    if not have(PIPELINE):
        return False, "missing %s" % PIPELINE
    src = _pipeline()
    lines = []
    problems = []

    # a lock file on the HOST, checked before the guest is touched
    if not re.search(r"flock|lock|LOCK", src):
        problems.append("the pipeline has no run lock: two runs on one "
                        "guest overwrite each other's capture, the GO "
                        "file and the agent, and the result is evidence "
                        "that belongs to neither run")
    else:
        lines.append("the pipeline takes a run lock")

    # and the lock must be taken BEFORE the guest is touched
    if not re.search(r"LOCK|flock", src):
        pass
    else:
        m = re.search(r"(LOCK|flock)", src)
        push = src.find("adb push")
        if push > 0 and m.start() > push:
            problems.append("the lock is taken AFTER the first guest "
                            "write: the artefacts can already be "
                            "overwritten by the time the lock is held")
        else:
            lines.append("the lock is taken before the guest is written to")

    if problems:
        lines.append("VIOLATION: %s" % problems)
        return False, "\n".join(lines)
    lines.append("only one run may touch the guest at a time")
    return True, "\n".join(lines)
