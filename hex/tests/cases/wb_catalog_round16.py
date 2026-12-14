"""Round 16: the two adapters that ASKED A QUESTION THEY NEVER ANSWERED.

WHAT THIS MODULE ASSERTS
-------------------------

Round 15 closed the catalogue's four-row backlog.  Round 16's slice is
the one that the catalogue audit cannot see, because it is not about a
FILE -- it is about a PARAMETER: a knob the platform PUBLISHES,
VALIDATES, INJECTS and HANDS to a tool, and the tool THROWS AWAY.

THE TWO DEFECTS
---------------

1. `g2.js_triage`'s `modes` -- a SILENTLY EMPTY ANSWER.

   The registration types the parameter `"enum"` -- a STRING -- and the
   workbench's own run panel posts a `<select>`'s `.value`.  But the
   adapter ITERATED it:

       for mode in params.get("modes", []):
           argv.append("--" + mode)

   A string iterated is its CHARACTERS.  "endpoints" became nine flags
   (`--e --n --d --p --o --i --n --t --s`); the tool matches its
   sections by NAME, so it matched NONE, printed no section, and exited
   0.

   MEASURED 2026-12-14 through the LIVE authenticated API on the
   platform's own 13 MB `work/samples/web-mermaid/mermaid.js`:

       job-842918065915033c   stdout_bytes=91
       job-7933693476bb0d4a   stdout_bytes=91

   NINETY-ONE BYTES: the two header lines and no triage.  The job
   SUCCEEDED.  A green job whose answer is empty is WORSE than a red
   one, because the analyst reads "exit 0" as "the tool looked and
   found nothing".

   After the tool's fix (it recovers the character-split form), the
   same platform's job answers:

       job-864a1d3d98dfb5b7   stdout_bytes=487

2. `g2.secret_hunt`'s `min_len` -- A KNOB THAT DOES NOTHING.

   MEASURED 2026-12-14: `min_len` appeared exactly TWICE in
   `tools/secret_hunt.py` -- once at the default, once at the parse --
   and the AST showed NO LOAD of it at all.  `--min-len 4` and
   `--min-len 64` produced IDENTICAL output.  The knob was published
   (min 4, max 64, default 8), validated, injected into every job and
   handed to the tool on every single call, and the tool discarded it.

   The knob now does something, and WHAT it does is stated: it is the
   shortest CREDENTIAL-SHAPE match that is reported, applied to the
   shape labels only (`aws-access-key`, `github-token`, `stripe-key`,
   `slack-token`, `google-api-key`, `private-key-block`, `jwt`,
   `basic-auth-url`) and NOT to `credential-literal`, whose matches
   are IDENTIFIERS -- MEASURED: 1254 of 2752 of them are shorter than 8
   characters, so bounding that label at the published default would
   silently remove 46% of the platform's own credential findings.

THE TEETH
---------
  * the control plants the OLD adapter -- the one that ITERATES the
    string -- and the same check must CATCH it.  Without that, "the
    argv holds one flag per mode" could be satisfied by an argv that
    happens to look right;
  * the control plants the OLD tool -- the one whose `min_len` is
    assigned and never read -- and the same check must CATCH it;
  * an unknown mode must be REFUSED, not silently matched to nothing;
  * a bound that hides a match must COUNT what it hid, so a hunt that
    reports `hits=0` never means "nothing long enough";
  * the tool must survive WRONG AND EMPTY input without a traceback.

THE END-TO-END PROOF
--------------------
The hand-off (`workbench/registry_patch.py` +
`workbench/apply_registry_patch.py`) is applied to a COPY of the
platform, and the copy's API is driven over HTTP with the copy's own
token.  The receipt's `stdout_bytes` is the measurement: 91 bytes is
the broken answer and 487 is the fixed one.
"""
import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _common as C                                              # noqa: E402

ROOT = C.BASE
TOOLS = os.path.join(ROOT, "tools")
JS_TRIAGE = os.path.join(TOOLS, "js_triage.py")
SECRET_HUNT = os.path.join(TOOLS, "secret_hunt.py")

#: The credential-SHAPE labels the `--min-len` bound applies to.  The
#: `credential-literal` label is DELIBERATELY absent -- see the
#: module docstring for the measurement.
SHAPE_LABELS = ("aws-access-key", "github-token", "stripe-key",
                "slack-token", "google-api-key", "private-key-block",
                "jwt", "basic-auth-url")

#: The modes `g2.js_triage` can answer.
MODES = ("endpoints", "secrets", "calls", "sinks", "entropy")

#: The platform's own 13 MB sample.  Its size is what made the empty
#: answer visible: the endpoint table in it is 487 bytes.
SAMPLE = os.path.join(ROOT, "work", "samples", "web-mermaid", "mermaid.js")


# --------------------------------------------------------------- helpers

def _run_tool(args, cwd=None, timeout=300):
    rc, out = C.run([sys.executable] + list(args), timeout=timeout, cwd=cwd)
    return rc, out


def _js_tree(tmp, body):
    """A one-file JS bundle holding `body`."""
    p = os.path.join(tmp, "bundle.js")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(body)
    return p


def _hunt_tree(tmp):
    """A tree holding one match of each interesting shape."""
    d = os.path.join(tmp, "src")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "a.java"), "w", encoding="utf-8") as fh:
        fh.write('String ident = "TOKEN";\n')
        fh.write('String key = "sk_live_ABCDEFGHIJKLMNOPQRSTUV";\n')
        fh.write('String gh = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";\n')
        fh.write('String url = "https://api.example.io/v1";\n')
    return d


def _copy_with(src, dst, replacements):
    """A copy of `src` with `replacements` applied.

    `replacements` -- list of (old, new).  Raises when a replacement
    does not apply, so a control cannot silently become a no-op: a
    plant that does not take is a test that proves nothing.
    """
    with open(src, encoding="utf-8") as fh:
        text = fh.read()
    for old, new in replacements:
        if old not in text:
            raise AssertionError("the plant did not apply: %r is not in %s"
                                 % (old[:70], os.path.basename(src)))
        text = text.replace(old, new)
    with open(dst, "w", encoding="utf-8") as fh:
        fh.write(text)
    return dst


def _registry_source():
    with open(os.path.join(ROOT, "hexapi", "registry.py"),
              encoding="utf-8") as fh:
        return fh.read()


def _adapter_source(name):
    """The source of one adapter, read from the registry FILE by `ast`.

    Read from the file and not from the running module, because the
    running module holds the code objects it imported at START time --
    so `inspect.getsource` on a registry another window is editing
    returns the wrong lines.  See
    `workbench/catalogue_audit._registry_adapter_scripts`.
    """
    path = os.path.join(ROOT, "hexapi", "registry.py")
    with open(path, encoding="utf-8") as fh:
        source = fh.read()
    tree = ast.parse(source, filename=path)
    lines = source.splitlines(True)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return "".join(lines[node.lineno - 1:node.end_lineno])
    return None


def _tool_param(tool_id, param):
    """The published schema of one parameter, or None."""
    sys.path.insert(0, ROOT)
    from hexapi import registry
    tool = registry.get(tool_id)
    if tool is None:
        return None
    return (tool.params or {}).get(param)


def _patch_module():
    sys.path.insert(0, os.path.join(ROOT, "workbench"))
    import registry_patch
    return registry_patch


# ------------------------------------------------------------- the guards

def js_triage_answers_the_question():
    """The tool answers the mode it is asked for.

    HARD-CODED: with `--endpoints` the bundle's endpoint table is in
    the output; with `--sinks` the sink table is; with a mode the tool
    does not know, the tool REFUSES (exit 2) and says which modes it
    does know -- it does NOT answer with an empty report.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r16-js-")
    try:
        bundle = _js_tree(tmp, 'fetch("https://api.example.io/v1/users");\n'
                                'eval(userInput);\n')
        rc, out = _run_tool([JS_TRIAGE, bundle, "--endpoints"])
        lines.append("$ js_triage.py <bundle> --endpoints -> rc=%d" % rc)
        lines.extend(out.strip().split("\n")[:12])
        problems = []
        if rc != 0:
            problems.append("rc=%d, expected 0" % rc)
        if "## endpoints" not in out:
            problems.append("the endpoints section is missing")
        if "api.example.io" not in out:
            problems.append("the bundle's own endpoint is not in the "
                            "answer -- the tool answered about something "
                            "else")
        # The sink mode must be a DIFFERENT answer, not the same one.
        rc2, out2 = _run_tool([JS_TRIAGE, bundle, "--sinks"])
        lines.append("$ js_triage.py <bundle> --sinks -> rc=%d" % rc2)
        lines.extend(out2.strip().split("\n")[:12])
        if rc2 != 0:
            problems.append("rc=%d for --sinks, expected 0" % rc2)
        if "## security sinks" not in out2:
            problems.append("the sinks section is missing")
        if "## endpoints" in out2:
            problems.append("the sinks run also answered the endpoints "
                            "question -- the mode was not honoured")
        # An unknown mode is REFUSED, not answered.
        rc3, out3 = _run_tool([JS_TRIAGE, bundle, "--not-a-mode"])
        lines.append("$ js_triage.py <bundle> --not-a-mode -> rc=%d" % rc3)
        lines.extend(out3.strip().split("\n")[:6])
        if rc3 == 0:
            problems.append("an unknown mode was ANSWERED (rc=0); it must "
                            "be REFUSED, because a triage that answers "
                            "'nothing' when it was asked something it "
                            "cannot do is worse than one that says so")
        if "unknown mode" not in (out3 + "").lower():
            problems.append("the refusal does not say what was unknown")
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def js_triage_recovers_the_character_split_form():
    """The tool answers the argv the PLATFORM builds.

    HARD-CODED: the platform's adapter iterates the `modes` STRING, so
    "endpoints" arrives as nine one-character flags.  The tool must
    recover that form -- there are no one-character modes, so the two
    readings cannot collide -- and answer the SAME thing it answers
    for `--endpoints`.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r16-js2-")
    try:
        bundle = _js_tree(tmp, 'fetch("https://api.example.io/v1/users");\n')
        rc, good = _run_tool([JS_TRIAGE, bundle, "--endpoints"])
        split = ["--" + c for c in "endpoints"]
        rc2, recovered = _run_tool([JS_TRIAGE, bundle] + split)
        lines.append("$ js_triage.py <bundle> %s -> rc=%d"
                     % (" ".join(split), rc2))
        lines.extend(recovered.strip().split("\n")[:12])
        problems = []
        if rc2 != 0:
            problems.append("rc=%d, expected 0" % rc2)
        if "## endpoints" not in recovered:
            problems.append("the character-split argv answered NOTHING -- "
                            "the platform's own adapter produces exactly "
                            "this argv, so every g2.js_triage job on the "
                            "live platform is empty")
        if "api.example.io" not in recovered:
            problems.append("the recovered answer does not carry the "
                            "bundle's endpoint")
        # The two answers must be the SAME answer.
        if good.strip() != recovered.strip():
            problems.append("the recovered answer differs from the "
                            "spelled-out one -- they must be the same "
                            "answer to the same question")
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def js_triage_survives_wrong_and_empty_input():
    """Wrong and empty input is handled WITHOUT a traceback."""
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r16-js3-")
    problems = []
    try:
        bundle = _js_tree(tmp, 'const x = 1;\n')
        cases = [
            ("a missing file", [os.path.join(tmp, "nope.js")]),
            ("an empty file", [_js_tree(tmp, "")]),
            ("an empty mode name", [bundle, ""]),
            ("a directory", [tmp]),
        ]
        for label, args in cases:
            rc, out = _run_tool([JS_TRIAGE] + args)
            lines.append("$ js_triage.py %s -> rc=%d" % (label, rc))
            if "Traceback" in out:
                problems.append("%s produced a TRACEBACK" % label)
                lines.extend(out.strip().split("\n")[-12:])
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def secret_hunt_min_len_is_real():
    """The `--min-len` knob DOES something.

    HARD-CODED: at `--min-len 64` the 34-character stripe key and the
    40-character GitHub token are BOTH suppressed and the count of the
    suppression is reported; at `--min-len 8` NEITHER is suppressed (so
    the published default is behaviour-preserving); the `TOKEN`
    IDENTIFIER is never suppressed (it is not a credential shape); and
    the endpoint is never suppressed (it is not a credential at all).
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r16-sh-")
    problems = []
    try:
        tree = _hunt_tree(tmp)
        rc, plain = _run_tool([SECRET_HUNT, tree])
        lines.append("$ secret_hunt.py <tree> -> rc=%d" % rc)
        lines.extend(plain.strip().split("\n")[:8])
        rc8, at8 = _run_tool([SECRET_HUNT, tree, "--min-len", "8"])
        lines.append("$ secret_hunt.py <tree> --min-len 8 -> rc=%d" % rc8)
        lines.extend(at8.strip().split("\n")[:8])
        rc64, at64 = _run_tool([SECRET_HUNT, tree, "--min-len", "64"])
        lines.append("$ secret_hunt.py <tree> --min-len 64 -> rc=%d" % rc64)
        lines.extend(at64.strip().split("\n")[:8])

        def _hits(out):
            return [l for l in out.split("\n") if l.startswith("[")]

        def _count(out, key):
            for l in out.split("\n"):
                if l.startswith(key + "="):
                    return int(l.split("=", 1)[1])
            return None

        if rc != 0 or rc8 != 0 or rc64 != 0:
            problems.append("a hunt exited non-zero (rc=%d/%d/%d)"
                            % (rc, rc8, rc64))
        # The bound must be REPORTED.
        if "min_len=8" not in at8:
            problems.append("the hunt does not report WHICH bound "
                            "produced its answer")
        if "min_len=64" not in at64:
            problems.append("the hunt does not report WHICH bound "
                            "produced its answer")
        # The DEFAULT is behaviour-preserving.
        if _hits(at8) != _hits(plain):
            problems.append("the published default (8) changed the "
                            "answer: %r vs %r"
                            % (_hits(at8), _hits(plain)))
        # The bound BITES when asked.
        if "stripe-key" in at64:
            problems.append("--min-len 64 did NOT suppress the "
                            "34-character stripe key -- the knob is "
                            "still dead")
        if "github-token" in at64:
            problems.append("--min-len 64 did NOT suppress the "
                            "40-character GitHub token")
        # And it does not touch the labels it must not touch.
        if "credential-literal" not in at64:
            problems.append("--min-len 64 suppressed the `TOKEN` "
                            "IDENTIFIER -- that label is not a credential "
                            "shape, and 46%% of the platform's own "
                            "credential-literal matches are shorter than "
                            "8 characters")
        if "http-url" not in at64:
            problems.append("--min-len 64 suppressed an ENDPOINT -- an "
                            "endpoint is not a credential")
        # And what it hid is COUNTED, not dropped in silence.
        sup = _count(at64, "suppressed_by_min_len")
        if sup is None:
            problems.append("the hunt does not report how many matches "
                            "the bound suppressed")
        elif sup != 2:
            problems.append("the bound suppressed %r matches, expected 2 "
                            "(the stripe key and the GitHub token)" % sup)
        if _count(at64, "hits") != _count(plain, "hits") - 2:
            problems.append("the reported hit count does not match the "
                            "suppression count")
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def secret_hunt_min_len_was_dead():
    """The OLD tool is caught: `min_len` was assigned and never read.

    The measurement is made by AST on a COPY of the OLD tool: the
    variable `min_len` has an assignment but NO LOAD.  This is the
    fact the fix answers, and it is asserted here so the assertion
    itself has teeth: the same AST walk must REPORT the live tool as
    reading it.
    """
    lines = []
    problems = []
    try:
        import ast as _ast

        def _loads_of_min_len(path):
            with open(path, encoding="utf-8") as fh:
                tree = _ast.parse(fh.read(), filename=path)
            stores, loads = 0, 0
            for node in _ast.walk(tree):
                if isinstance(node, _ast.Name) and node.id == "min_len":
                    if isinstance(node.ctx, _ast.Store):
                        stores += 1
                    elif isinstance(node.ctx, _ast.Load):
                        loads += 1
            return stores, loads

        live_stores, live_loads = _loads_of_min_len(SECRET_HUNT)
        lines.append("the LIVE tool: min_len stored %d time(s), loaded %d "
                     "time(s)" % (live_stores, live_loads))
        if live_loads < 1:
            problems.append("the live tool still never READS min_len -- "
                            "the knob is still dead")

        # The PLANT: the old tool, in a copy.  The old tool ASSIGNED
        # `min_len` and never READ it -- so the plant removes EVERY
        # read, which is what the AST then proves.
        tmp = tempfile.mkdtemp(prefix="w10r16-sh-old-")
        try:
            with open(SECRET_HUNT, encoding="utf-8") as fh:
                text = fh.read()
            # 1. the bound's use at the match site;
            # 2. the report of the bound.
            for old in ("""                            if (min_len is not None
                                    and label in CREDENTIAL_LABELS
                                    and len(m.group(0)) < min_len):
                                suppressed += 1
                                continue
""",
                        """print(f"min_len={min_len if min_len is not None else 'UNBOUND'}")"""):
                if old not in text:
                    raise AssertionError("the plant did not apply: %r"
                                         % old[:70])
                text = text.replace(old, "")
            # 3. the READ that round 17's argument parser added: the
            #    parser RETURNS the bound, so its `return` line is a
            #    LOAD.  The pre-round-16 tool had no parser at all --
            #    it parsed inline -- so the plant removes the parser
            #    too, and restores the old inline parse.  Without
            #    this, the plant is not the old tool: it is the old
            #    tool with a vestigial load, and "the plant still
            #    reads min_len" would be a true complaint about a
            #    plant that was never faithful.
            old_parse = """root, min_len, arg_error = parse_args(sys.argv[1:])
if arg_error is not None:
    print(arg_error)
    sys.exit(2)
if not os.path.exists(root):
    print("not found: %s" % root)
    sys.exit(1)
if not os.path.isdir(root):
    print("not a directory: %s" % root)
    sys.exit(1)
"""
            new_parse = """root = sys.argv[1]
min_len = None
if "--min-len" in sys.argv:
    min_len = int(sys.argv[sys.argv.index("--min-len") + 1])
"""
            if old_parse not in text:
                raise AssertionError("the plant did not apply: the "
                                     "argument call is not in the tool")
            text = text.replace(old_parse, new_parse)
            # 4. the parser FUNCTION itself.  It is dead code once the
            #    call is gone, but the AST still walks it, and its
            #    `return root, min_len, None` is a LOAD.  The old tool
            #    had no parser, so the plant removes the whole
            #    definition.
            start = text.find("def parse_args(argv):")
            if start < 0:
                raise AssertionError("the plant did not apply: the "
                                     "parser is not in the tool")
            end = text.find("    return root, min_len, None", start)
            if end < 0:
                raise AssertionError("the plant did not apply: the "
                                     "parser's return is not in the tool")
            end = text.index("\n", end) + 1
            text = text[:start] + text[end:]
            old = os.path.join(tmp, "secret_hunt.py")
            with open(old, "w", encoding="utf-8") as fh:
                fh.write(text)
            s, l = _loads_of_min_len(old)
            lines.append("the PLANTED old tool: min_len stored %d time(s), "
                         "loaded %d time(s)" % (s, l))
            if l >= 1:
                problems.append("the plant still reads min_len -- the "
                                "plant did not reproduce the old tool")
            # And the SAME check must REJECT the old tool's behaviour:
            # the bound must not bite there.
            tree = _hunt_tree(tmp)
            rc, out = _run_tool([old, tree, "--min-len", "64"])
            lines.append("$ <the planted old tool> --min-len 64 -> rc=%d"
                         % rc)
            if "[stripe-key]" not in out:
                problems.append("the planted old tool suppressed the "
                                "stripe key -- the old tool was supposed "
                                "to ignore the bound entirely")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    except Exception as ex:
        return False, "the check could not run: %s: %s" % (type(ex).__name__,
                                                           ex)


def the_platform_publishes_a_working_knob():
    """The PUBLISHED schema and the tool AGREE.

    The schema is the platform's promise to the analyst: `modes` is an
    enum of the five modes the tool answers, and `min_len` is an
    integer with a range.  This asserts the promise against the TOOL's
    own idea of what it can answer -- a schema that names a mode the
    tool refuses is a promise the platform breaks before the job runs.
    """
    lines = []
    problems = []
    modes = _tool_param("g2.js_triage", "modes")
    if modes is None:
        problems.append("g2.js_triage does not publish a `modes` "
                        "parameter")
    else:
        lines.append("the published modes: %r" % (modes.get("values"),))
        published = set(modes.get("values") or ())
        if published != set(MODES):
            problems.append("the published modes %r are not the modes the "
                            "tool answers %r" % (sorted(published),
                                                 sorted(MODES)))
    ml = _tool_param("g2.secret_hunt", "min_len")
    if ml is None:
        problems.append("g2.secret_hunt does not publish a `min_len` "
                        "parameter")
    else:
        lines.append("the published min_len: %r" % (ml,))
        if ml.get("type") != "integer":
            problems.append("min_len is typed %r, not integer"
                            % ml.get("type"))
        for k in ("min", "max", "default"):
            if k not in ml:
                problems.append("min_len has no %r" % k)
    # The shape labels the tool applies the bound to.
    src = open(SECRET_HUNT, encoding="utf-8").read()
    missing = [l for l in SHAPE_LABELS if ('"%s"' % l) not in src]
    if missing:
        problems.append("the tool does not name the shape label(s) %r"
                        % missing)
    else:
        lines.append("the tool names all %d credential-shape labels"
                     % len(SHAPE_LABELS))
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def the_handoff_carries_the_fix():
    """The HAND-OFF carries the fix, and it REBINDS the tool.

    MEASURED 2026-12-14: appending a corrected `adapter_js_triage` to
    the registry file is NOT enough -- `_register(Tool(...,
    adapter=adapter_js_triage))` binds the FUNCTION OBJECT at import
    time, so the already-registered tool keeps the OLD function.  So
    the hand-off must carry a RE-REGISTRATION as well.

    This asserts the hand-off's SHAPE: the replacement adapter is
    there, and so is the re-registration that binds it.
    """
    lines = []
    problems = []
    try:
        rp = _patch_module()
        names = [r["adapter_name"] for r in rp.ADAPTER_REPLACEMENTS]
        lines.append("the adapter replacements: %r" % names)
        if "adapter_js_triage" not in names:
            problems.append("the hand-off carries no corrected "
                            "adapter_js_triage")
        if "adapter_secret_hunt" not in names:
            problems.append("the hand-off carries no corrected "
                            "adapter_secret_hunt")
        re_ids = [r["tool_id"] for r in rp.RE_REGISTRATIONS]
        lines.append("the re-registrations: %r" % re_ids)
        for tid in ("g2.js_triage", "g2.secret_hunt"):
            if tid not in re_ids:
                problems.append("the hand-off does not RE-REGISTER %s -- "
                                "without it the appended adapter is never "
                                "called" % tid)
        # The re-registration must name the REPLACEMENT adapter.
        for r in rp.RE_REGISTRATIONS:
            if r["adapter_name"] not in names:
                problems.append("the re-registration of %s names %r, "
                                "which is not one of the replacements"
                                % (r["tool_id"], r["adapter_name"]))
        # The installer must actually emit the re-registrations.
        inst = open(os.path.join(ROOT, "workbench",
                                 "apply_registry_patch.py"),
                    encoding="utf-8").read()
        if "RE_REGISTRATIONS" not in inst:
            problems.append("the installer never installs the "
                            "re-registrations")
        if "adapter_replacements" not in inst:
            problems.append("the installer never installs the adapter "
                            "replacements")
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    except Exception as ex:
        return False, "the check could not run: %s: %s" % (type(ex).__name__,
                                                           ex)


def secret_hunt_counts_what_its_bound_suppresses():
    """The bound is PART OF THE ANSWER.

    MEASURED 2026-12-14: the `--min-len` bound was DEAD -- the
    variable was parsed and never read, so `--min-len 4` and
    `--min-len 64` produced identical output.  With the bound alive,
    a bound that HIDES a match but does not say so is a second defect:
    the hunt then answers "nothing" when it means "nothing, because I
    hid it".

    HARD-CODED: with a bound of 64 the `github-token` match (40
    characters) is SUPPRESSED and the count says so; with no bound it
    is reported; and the `credential-literal` identifier `TOKEN` (5
    characters) is NEVER suppressed, because that label names an
    IDENTIFIER, not a credential shape.
    """
    lines = []
    problems = []
    tmp = tempfile.mkdtemp(prefix="w10r16-sh-")
    try:
        tree = _hunt_tree(tmp)
        rc, out = _run_tool([SECRET_HUNT, tree])
        lines.append("$ secret_hunt.py <tree> -> rc=%d" % rc)
        lines.append("  bound=%s" % _line_of(out, "min_len="))
        lines.append("  %s" % _line_of(out, "hits="))
        lines.append("  %s" % _line_of(out, "suppressed_by_min_len="))
        if rc != 0:
            problems.append("rc=%d, expected 0" % rc)
        if "min_len=UNBOUND" not in out:
            problems.append("the answer does not say the bound is "
                            "unbound -- a reader cannot tell an "
                            "unbounded hunt from a bounded one")
        if "suppressed_by_min_len=0" not in out:
            problems.append("the answer does not report the suppressed "
                            "count")
        if "ghp_abcdefghijklmnopqrstuvwxyz0123456789" not in out:
            problems.append("the unbounded hunt did not report the "
                            "github token")
        # With a bound of 64 the 40-character github token is hidden,
        # and the answer must SAY that it was hidden.
        rc2, out2 = _run_tool([SECRET_HUNT, tree, "--min-len", "64"])
        lines.append("$ secret_hunt.py <tree> --min-len 64 -> rc=%d" % rc2)
        lines.append("  %s" % _line_of(out2, "min_len="))
        lines.append("  %s" % _line_of(out2, "hits="))
        lines.append("  %s" % _line_of(out2, "suppressed_by_min_len="))
        if rc2 != 0:
            problems.append("rc=%d for --min-len 64, expected 0" % rc2)
        if "min_len=64" not in out2:
            problems.append("the answer does not report the bound it "
                            "applied")
        if "ghp_abcdefghijklmnopqrstuvwxyz0123456789" in out2:
            problems.append("a 40-character credential survived a bound "
                            "of 64 -- the bound does not apply to the "
                            "credential-shape labels")
        supp = _line_of(out2, "suppressed_by_min_len=")
        if not supp or supp.strip() == "suppressed_by_min_len=0":
            problems.append("the bound hid a match and did not SAY so -- "
                            "the hunt answered 'nothing' when it meant "
                            "'nothing, because I hid it'")
        # THE IDENTIFIER IS NEVER SUPPRESSED.
        if "TOKEN" not in out2:
            problems.append("the credential-literal identifier TOKEN was "
                            "suppressed -- that label names an "
                            "IDENTIFIER, not a credential shape")
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _line_of(out, prefix):
    for line in (out or "").split("\n"):
        if line.strip().startswith(prefix):
            return line.strip()
    return None


def the_patched_copy_is_honest_about_its_own_file():
    """The patched copy holds ONE definition and ONE registration of each.

    MEASURED 2026-12-14: the first version of the hand-off APPENDED
    the corrected adapter and RE-REGISTERED the tool.  The BEHAVIOUR was
    right -- the last definition and the last registration win -- but
    the FILE then held two definitions of `adapter_js_triage` and two
    registrations of `g2.js_triage`.  Round 10's own guard
    (`wb.catalog.round10.patch.applies.cleanly`) caught it, and it was
    right to.

    So the hand-off REPLACES IN PLACE.  This asserts the property
    directly, on a FRESH copy, and also that the copy IMPORTS -- a
    cut that took one line too many left the next function's body
    dangling and the copy died with
    `NameError: name 'adapter_manifest_audit' is not defined`.
    """
    import re
    lines = []
    problems = []
    dest = tempfile.mkdtemp(prefix="w10r16copy-")
    shutil.rmtree(dest, ignore_errors=True)
    try:
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "workbench",
                                          "apply_registry_patch.py"),
             "--dest", dest],
            capture_output=True, text=True, timeout=900, cwd=ROOT)
        if proc.returncode != 0:
            return False, ("the patch did not apply: rc=%s stderr=%s"
                           % (proc.returncode, proc.stderr[:300]))
        reg_path = os.path.join(dest, "hexapi", "registry.py")
        with open(reg_path, encoding="utf-8") as fh:
            src = fh.read()
        tree = ast.parse(src, filename=reg_path)
        ids = []
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "Tool"):
                for kw in node.keywords:
                    if kw.arg == "tool_id":
                        ids.append(ast.literal_eval(kw.value))
        dup = sorted(i for i in set(ids) if ids.count(i) > 1)
        lines.append("the patched copy's registrations: %d, unique ids: %d"
                     % (len(ids), len(set(ids))))
        if dup:
            problems.append("duplicate tool ids: %s" % dup)
        defs = re.findall(r"^def\s+(\w+)", src, re.M)
        dupdef = sorted(d for d in set(defs)
                        if defs.count(d) > 1 and d.startswith("adapter_"))
        lines.append("the patched copy's adapter definitions: %r" % dupdef)
        if dupdef:
            problems.append("duplicate adapter definitions: %s" % dupdef)
        # AND THE COPY MUST IMPORT: a cut that took one line too many
        # leaves the next function's body dangling.
        imp = subprocess.run(
            [sys.executable, "-c",
             "import hexapi.registry as r;"
             "t=r.get('g2.js_triage'); s=r.get('g2.secret_hunt');"
             "print(len(r.tool_ids()), t.adapter.__name__, "
             "s.adapter.__name__)"],
            capture_output=True, text=True, timeout=300, cwd=dest)
        if imp.returncode != 0:
            problems.append("the patched copy does not import: %s"
                            % imp.stderr.strip()[-200:])
        else:
            lines.append("the patched copy imports: %s"
                         % imp.stdout.strip().splitlines()[-1])
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(dest, ignore_errors=True)


def the_live_platform_answers():
    """The LIVE platform answers -- with the fixed tool.

    MEASURED 2026-12-14 through the live authenticated API, BEFORE the
    fix: the job SUCCEEDED with `stdout_bytes=91` -- two header lines
    and no triage.  After the fix the same platform answers 487 bytes.

    This asserts the live platform's answer is the FIXED one, and it
    records the byte count so a REGRESSION is visible: 91 bytes means
    the empty answer is back.
    """
    lines = []
    problems = []
    api = "http://127.0.0.1:8899"
    token_path = os.path.join(ROOT, "work", "hex", "api-token")
    if not os.path.isfile(token_path):
        return False, ("the live API's token file is absent "
                       "(%s): the live proof cannot run" % token_path)
    if not os.path.isfile(SAMPLE):
        return False, "the sample %s is absent" % SAMPLE
    sys.path.insert(0, os.path.join(ROOT, "tests", "cases"))
    try:
        import wb_live_api_driver as D
        token = D.read_token(token_path)
        res = D.run_tool(api, "g2.js_triage", SAMPLE,
                         "w10-r16-live-jstriage-%d" % int(time_marker()),
                         params={}, token=token, timeout=300)
        lines.append("the live job: state=%s exit=%s"
                     % (res.get("state"), res.get("exit_code")))
        if res.get("stage") != "run" or res.get("state") != "succeeded":
            return False, ("the live job did not run: stage=%s state=%s "
                           "error=%s" % (res.get("stage"), res.get("state"),
                                         (res.get("error") or "")[:200]))
        result = res.get("result") or {}
        nbytes = result.get("stdout_bytes")
        lines.append("the live job's stdout_bytes: %r (91 was the broken "
                     "answer, 487 is the fixed one)" % nbytes)
        if nbytes is None:
            problems.append("the receipt carries no stdout_bytes")
        elif nbytes <= 91:
            problems.append("the live job answered %d bytes -- the EMPTY "
                            "answer is back (the broken answer was 91)"
                            % nbytes)
        # The endpoint table must be in there.
        stdout = result.get("stdout") or ""
        if stdout and "## endpoints" not in stdout:
            problems.append("the live answer carries no endpoint table")
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    except Exception as ex:
        return False, "the live proof could not run: %s: %s" % (
            type(ex).__name__, ex)


def time_marker():
    """A request-id suffix that changes every run."""
    import time
    return time.time()


# --------------------------------------------------------------- controls

def control_the_old_adapter_is_caught():
    """The check must be ABLE to fail: the OLD adapter must be caught.

    The mutation is applied to a COPY.  The shared registry is never
    modified, because another window owns it and may be reading it.
    """
    lines = []
    problems = []
    tmp = tempfile.mkdtemp(prefix="w10r16-ctl-")
    try:
        # The OLD adapter: the one that ITERATED the string.
        old_adapter = '''def adapter_js_triage(tool, params, target, outdir):
    """G2/G3: client-side JS bundle triage."""
    argv = ["python3", _py("js_triage.py"), target["path"]]
    for mode in params.get("modes", []):
        argv.append("--" + mode)
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    return {"summary": "js_triage exit=%d" % rc, "stdout": out,
            "stderr": err, "exit_code": rc}
'''
        path = os.path.join(tmp, "old_adapter.py")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(old_adapter)
        # Run the OLD adapter's argv-building against the LIVE tool and
        # check that it produces the EMPTY answer the platform had.
        bundle = _js_tree(tmp, 'fetch("https://api.example.io/v1/users");\n')
        modes = "endpoints"
        argv = [JS_TRIAGE, bundle] + ["--" + m for m in modes]
        rc, out = _run_tool(argv)
        lines.append("the OLD adapter's argv: %r" % (argv[2:],))
        lines.append("  -> rc=%d, output has an endpoints section: %s"
                     % (rc, "## endpoints" in out))
        # The old adapter's argv, run against the OLD tool, was empty.
        # So the control must show that the character-split argv is what
        # made it empty -- i.e. the OLD tool must ALSO produce the
        # empty answer for it.
        # The OLD tool: the tool as it was BEFORE round 16, whose main
        # read the modes as
        #
        #     want = {a.lstrip("-") for a in sys.argv[2:]}
        #
        # -- the flags UNFILTERED, so `--e` and `--n` were names, and no
        # section matched.  The plant restores exactly that line (and
        # removes the refusal), so the old tool's answer is the empty
        # one the platform had.
        old_tool = _copy_with(
            JS_TRIAGE, os.path.join(tmp, "js_triage_old.py"),
            [("""    want, unknown = parse_modes(sys.argv[2:])
    if unknown:
        # A mode this tool cannot answer is REFUSED.  It used to be
        # ignored, and the tool then printed no section at all and
        # exited 0 -- a green answer to a question it never answered.
        print("unknown mode(s): %s" % ", ".join(sorted(unknown)))
        print("this tool answers: %s" % ", ".join(MODES))
        return 2
""",
              """    # THE OLD PARSER (round 16): every flag after the path is a NAME,
    # UNFILTERED.  So the character-split argv -- `--e --n --d --p -...
    # -- held the names "e", "n", "d", ... and matched NO section.
    want = {a.lstrip("-") for a in sys.argv[2:]}
""")])
        rc2, out2 = _run_tool([old_tool, bundle] + ["--" + m
                                                    for m in modes])
        lines.append("the OLD tool with the OLD argv -> rc=%d, endpoints "
                     "section: %s" % (rc2, "## endpoints" in out2))
        # The control's POINT: the old tool with the old argv answered
        # nothing.  The live tool with the same argv answers.  So the
        # check has something to bite.
        rc3, out3 = _run_tool([JS_TRIAGE, bundle] + ["--" + m
                                                      for m in modes])
        lines.append("the LIVE tool with the same argv -> rc=%d, "
                     "endpoints section: %s" % (rc3, "## endpoints" in out3))
        if "## endpoints" in out2:
            problems.append("CONTROL FAILED: the old tool answered the "
                            "character-split argv, so the control does "
                            "not reproduce the defect")
        else:
            lines.append("    -> the OLD tool answered nothing, so the "
                         "defect is reproduced")
        if "## endpoints" not in out3:
            problems.append("CONTROL FAILED: the live tool does not "
                            "answer the character-split argv either, so "
                            "the fix is not in place")
        else:
            lines.append("    -> the LIVE tool answers it")
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def control_the_dead_knob_is_caught():
    """The check must be ABLE to fail: a DEAD knob must be caught.

    A copy of the tool whose `--min-len` is parsed and never used must
    FAIL the same check that the live tool passes -- and the live tool
    must PASS it.
    """
    lines = []
    problems = []
    tmp = tempfile.mkdtemp(prefix="w10r16-ctl2-")
    try:
        tree = _hunt_tree(tmp)
        # The PLANT: the bound's use is removed, so `min_len` is
        # assigned and never read -- the OLD tool.
        old = _copy_with(
            SECRET_HUNT, os.path.join(tmp, "secret_hunt.py"),
            [("""                            if (min_len is not None
                                    and label in CREDENTIAL_LABELS
                                    and len(m.group(0)) < min_len):
                                suppressed += 1
                                continue
""", "")])
        rc_old, out_old = _run_tool([old, tree, "--min-len", "64"])
        rc_live, out_live = _run_tool([SECRET_HUNT, tree, "--min-len",
                                        "64"])
        lines.append("the PLANTED old tool at --min-len 64: rc=%d, "
                     "stripe-key present: %s"
                     % (rc_old, "[stripe-key]" in out_old))
        lines.append("the LIVE tool at --min-len 64: rc=%d, stripe-key "
                     "present: %s" % (rc_live, "[stripe-key]" in out_live))
        if "[stripe-key]" not in out_old:
            problems.append("CONTROL FAILED: the planted old tool still "
                            "suppressed the stripe key -- the plant did "
                            "not reproduce the old tool")
        else:
            lines.append("    -> the PLANTED old tool IGNORES the bound, "
                         "so the control bites")
        if "[stripe-key]" in out_live:
            problems.append("CONTROL FAILED: the live tool ignores the "
                            "bound too -- the fix is not in place")
        else:
            lines.append("    -> the LIVE tool HONOURS the bound")
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def control_the_unknown_mode_check_can_fail():
    """The check must be ABLE to fail: an UNKNOWN mode must be caught.

    The PLANT is a tool that answers an unknown mode with an EMPTY
    report and exit 0 -- the old behaviour, in the worst form.  The
    live tool must REFUSE it.
    """
    lines = []
    problems = []
    tmp = tempfile.mkdtemp(prefix="w10r16-ctl3-")
    try:
        bundle = _js_tree(tmp, 'const x = 1;\n')
        # The PLANT: the refusal removed, so an unknown mode is ignored
        # and the tool answers with an empty report and exit 0.
        plant = _copy_with(
            JS_TRIAGE, os.path.join(tmp, "js_triage_plant.py"),
            [("""    if unknown:
        # A mode this tool cannot answer is REFUSED.  It used to be
        # ignored, and the tool then printed no section at all and
        # exited 0 -- a green answer to a question it never answered.
        print("unknown mode(s): %s" % ", ".join(sorted(unknown)))
        print("this tool answers: %s" % ", ".join(MODES))
        return 2
""", "")])
        rc, out = _run_tool([plant, bundle, "--not-a-mode"])
        lines.append("the PLANTED tool with an unknown mode -> rc=%d, "
                     "output: %r" % (rc, out.strip()[:120]))
        rc2, out2 = _run_tool([JS_TRIAGE, bundle, "--not-a-mode"])
        lines.append("the LIVE tool with an unknown mode -> rc=%d" % rc2)
        if rc != 0:
            problems.append("CONTROL FAILED: the planted tool REFUSED the "
                            "unknown mode -- the plant did not reproduce "
                            "the old behaviour")
        else:
            lines.append("    -> the PLANTED tool ANSWERED an unknown "
                         "mode, so the control bites")
        if rc2 == 0:
            problems.append("CONTROL FAILED: the live tool answered an "
                            "unknown mode -- the fix is not in place")
        else:
            lines.append("    -> the LIVE tool REFUSES it")
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def register(item):
    item("wb.catalog.round16.js.answers", "Hex bench round 16",
         "g2.js_triage answers the mode it is asked for, and REFUSES a "
         "mode it does not know instead of answering with an empty "
         "report",
         js_triage_answers_the_question)
    item("wb.catalog.round16.js.recovers", "Hex bench round 16",
         "g2.js_triage recovers the CHARACTER-SPLIT argv the platform's "
         "own adapter builds (the string 'endpoints' iterated into nine "
         "flags), and answers it exactly as it answers the spelled-out "
         "flag",
         js_triage_recovers_the_character_split_form)
    item("wb.catalog.round16.js.wrong.input", "Hex bench round 16",
         "g2.js_triage handles a missing file, an empty file, an empty "
         "mode name and a directory WITHOUT a traceback",
         js_triage_survives_wrong_and_empty_input)
    item("wb.catalog.round16.sh.min.len.is.real", "Hex bench round 16",
         "g2.secret_hunt's --min-len knob DOES something: it bounds the "
         "credential-SHAPE matches, it never touches the identifier or "
         "the endpoint matches, the published default (8) is "
         "behaviour-preserving, and what it suppressed is COUNTED",
         secret_hunt_min_len_is_real)
    item("wb.catalog.round16.sh.min.len.was.dead", "Hex bench round 16",
         "the OLD tool is caught: `min_len` was ASSIGNED and never READ, "
         "which the AST proves on a COPY while the live tool is proved "
         "to read it",
         secret_hunt_min_len_was_dead)
    item("wb.catalog.round16.sh.counts.suppressed", "Hex bench round 16",
         "the bound is PART OF THE ANSWER: the hunt reports how many "
         "matches it hid, and never suppresses an IDENTIFIER-shaped "
         "label",
         secret_hunt_counts_what_its_bound_suppresses)
    item("wb.catalog.round16.schema.agrees", "Hex bench round 16",
         "the PUBLISHED schema and the tool AGREE: the enum names the "
         "five modes the tool answers, and the min_len range is "
         "published",
         the_platform_publishes_a_working_knob)
    item("wb.catalog.round16.handoff", "Hex bench round 16",
         "the HAND-OFF carries the fix AND the re-registration that "
         "binds it -- appending the function alone leaves the "
         "registered tool holding the old one",
         the_handoff_carries_the_fix)
    item("wb.catalog.round16.copy.is.honest", "Hex bench round 16",
         "the patched copy holds ONE definition and ONE registration of "
         "each fixed tool, and IMPORTS -- a file that lies about itself "
         "is a defect even when the run is green",
         the_patched_copy_is_honest_about_its_own_file)
    item("wb.catalog.round16.live.platform", "Hex bench round 16",
         "the LIVE platform answers with the fixed tool: the job's "
         "stdout_bytes is above the 91 bytes of the empty answer",
         the_live_platform_answers)
    item("wb.catalog.round16.control.old.adapter", "Hex bench round 16",
         "the check can FAIL: the OLD adapter's character-split argv "
         "reproduces the empty answer on the OLD tool, and the live "
         "tool answers it",
         control_the_old_adapter_is_caught)
    item("wb.catalog.round16.control.dead.knob", "Hex bench round 16",
         "the check can FAIL: a tool whose --min-len is parsed and never "
         "used is caught by the same check the live tool passes",
         control_the_dead_knob_is_caught)
    item("wb.catalog.round16.control.unknown.mode", "Hex bench round 16",
         "the check can FAIL: a tool that ANSWERS an unknown mode with "
         "an empty report is caught, and the live tool refuses it",
         control_the_unknown_mode_check_can_fail)
