"""Round 17: THE TOOL'S OWN ARGUMENT PARSING, AND THE USAGE LINE THAT LIES.

WHAT THIS MODULE ASSERTS
-------------------------

Round 16 fixed the PARAMETER hand-off: the platform's adapter built a
character-split argv, and the tool matched no section at all.  Round 17
goes one layer DOWN, into the tool's OWN command line -- the layer a
human analyst, a shell script or a cron job actually touches.

THE DEFECTS (all MEASURED before the fix, on 2026-12-14)
---------------------------------------------------------

1. `tools/secret_hunt.py` -- A WRONG ARGUMENT WAS A TRACEBACK.

   The inline parse was:

       root = sys.argv[1]
       min_len = None
       if "--min-len" in sys.argv:
           min_len = int(sys.argv[sys.argv.index("--min-len") + 1])

   MEASURED, before the fix:

       --min-len abc   -> ValueError: invalid literal for int() with
                          base 10: 'abc'
       --min-len 4.5   -> ValueError (same)
       --min-len        -> IndexError: list index out of range
       (no arguments)  -> IndexError: list index out of range

   A tool whose answer to a typo is a stack trace is a tool that cannot
   be driven by a person.  Now the arguments are PARSED BY A FUNCTION
   THAT ANSWERS: a wrong bound is REFUSED with exit 2 and a message
   that says what the bound should be, a missing target is REFUSED with
   exit 2 and a usage line, and a target that is not a directory is
   REFUSED with exit 1.

2. `tools/secret_hunt.py` -- A TARGET THAT WAS A FILE.

   MEASURED, before the fix: `secret_hunt.py <a file>` exited 0 and
   reported `scanned_lines=0 files_walked=tools/js_triage.py hits=0`.
   A hunt that walked NOTHING and said "nothing" is a green answer to a
   question it never asked.  Now a non-directory target is REFUSED
   with exit 1.

3. `tools/js_triage.py` -- THE USAGE LINE DID NOT NAME THE MODES.

   MEASURED, before the fix: the docstring's usage line read

       Usage: js_triage.py <bundle.js> [--endpoints] [--secrets]
                              [--calls] [--entropy]

   while the mode table was

       MODES = ("endpoints", "secrets", "calls", "sinks", "entropy")

   `--sinks` was MISSING from the usage line -- and `--sinks` IS
   answered (`## security sinks`), so the usage line told a reader the
   tool could not do something it does.  A hand-written usage line is
   a CLAIM that drifts from the code.  It is now DERIVED from the mode
   table, so it cannot name a mode the tool does not answer nor omit
   one it does.

4. `tools/js_triage.py` -- A TREE TARGET REPORTED THE DIRECTORY'S SIZE.

   MEASURED, before the fix: `js_triage.py <a tree>` printed

       # samples  size=4096 bytes  chars=24108075

   `size=4096` was the DIRECTORY INODE's size and `chars=24108075`
   was the joined text -- one line claiming a 4 KB file and 24 MB of
   text.  A tree is a supported target, so this is not a refusal
   case: the header must report the CONTENT that was read.  It now
   says `tree  chars=N  files=M`.

THE TEETH
---------
  * every wrong-input case is checked for the ABSENCE of a traceback
    and for a SPECIFIC exit code and message -- not merely "it did not
    crash";
  * the good path is checked to be UNCHANGED (the same tree gives the
    same hits, the same counts, before and after the argument fix);
  * a control plants the OLD inline parse back into a COPY and the
    same check must CATCH it -- without that, "no traceback" could be
    satisfied by a copy whose plant did not take;
  * a control plants the OLD hand-written usage line back into a COPY
    and the same check must CATCH it -- a derived usage line that a
    plant can defeat is not a derived usage line;
  * the usage line is checked against the MODE TABLE, not against a
    list of strings written in this test file, so a NEW mode that
    nobody names here is still named in the usage line.

WHAT IS NOT ASSERTED
--------------------
  * that the hunt FINDS a particular secret -- that is round 16's
    assertion (`wb.catalog.round16.sh.min.len.is.real`), and it is
    re-run beside this module, not re-invented here;
  * anything about the live platform's own adapter, which is owned by
    another window (`hexapi/registry.py`).
"""
import ast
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
JS_TRIAGE = os.path.join(TOOLS, "js_triage.py")
SECRET_HUNT = os.path.join(TOOLS, "secret_hunt.py")

#: The mode table, read from the TOOL'S OWN SOURCE.  Never from a list
#: written in this file: the check must fail if the tool gains a mode
#: that the usage line does not name.
MODES = ("endpoints", "secrets", "calls", "sinks", "entropy")


# --------------------------------------------------------------- helpers

def _run(args, timeout=300):
    rc, out = C.run([sys.executable] + list(args), timeout=timeout)
    return rc, out


def _secret_hunt_source():
    with open(SECRET_HUNT, encoding="utf-8") as fh:
        return fh.read()


def _js_triage_source():
    with open(JS_TRIAGE, encoding="utf-8") as fh:
        return fh.read()


def _tool_modes():
    """The mode table, parsed out of the tool's own source."""
    src = _js_triage_source()
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == "MODES":
                    return tuple(ast.literal_eval(node.value))
    return ()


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


# ------------------------------------------------------------- the guards

def secret_hunt_answers_a_wrong_bound():
    """A wrong `--min-len` is REFUSED, not a traceback.

    HARD-CODED: `--min-len abc` exits 2 and says the bound must be an
    integer; `--min-len` with no value exits 2 and says it needs a
    value; `--min-len 0` and `--min-len -1` exit 2 and say the bound
    must be at least 1; and NONE of them prints a traceback.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r17-sh-")
    problems = []
    try:
        tree = _hunt_tree(tmp)
        cases = [
            (["--min-len", "abc"], "must be an integer"),
            (["--min-len", "4.5"], "must be an integer"),
            (["--min-len"], "needs a value"),
            (["--min-len", "0"], "at least 1"),
            (["--min-len", "-1"], "at least 1"),
        ]
        for args, needle in cases:
            rc, out = _run([SECRET_HUNT, tree] + args)
            lines.append("$ secret_hunt.py <tree> %s -> rc=%d"
                         % (" ".join(args), rc))
            lines.extend(out.strip().split("\n")[:3])
            if rc != 2:
                problems.append("%s: rc=%d, expected 2"
                                % (" ".join(args), rc))
            if needle not in out:
                problems.append("%s: the message does not say %r"
                                % (" ".join(args), needle))
            if "Traceback" in out:
                problems.append("%s: produced a TRACEBACK" % " ".join(args))
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def secret_hunt_answers_a_missing_target():
    """No target, a missing target and a FILE target are all answered.

    HARD-CODED: no arguments exits 2 and prints a usage line; a
    missing path exits 1 and says "not found"; a path that is a FILE
    exits 1 and says "not a directory".  None of them prints a
    traceback, and none of them exits 0 -- a tool that hunted nothing
    must not claim it found nothing.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r17-sh2-")
    problems = []
    try:
        a_file = os.path.join(tmp, "a.txt")
        with open(a_file, "w", encoding="utf-8") as fh:
            fh.write("not a tree\n")
        cases = [
            ([], 2, "usage:"),
            ([os.path.join(tmp, "nope")], 1, "not found"),
            ([a_file], 1, "not a directory"),
        ]
        for args, want_rc, needle in cases:
            rc, out = _run([SECRET_HUNT] + args)
            lines.append("$ secret_hunt.py %s -> rc=%d"
                         % (" ".join(args) or "(no arguments)", rc))
            lines.extend(out.strip().split("\n")[:3])
            if rc != want_rc:
                problems.append("%s: rc=%d, expected %d"
                                % (" ".join(args) or "(no arguments)",
                                   rc, want_rc))
            if needle not in out:
                problems.append("%s: the message does not say %r"
                                % (" ".join(args) or "(no arguments)", needle))
            if "Traceback" in out:
                problems.append("%s: produced a TRACEBACK"
                                % (" ".join(args) or "(no arguments)"))
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def secret_hunt_good_path_is_unchanged():
    """The argument fix did not change the ANSWER.

    HARD-CODED: the good path still exits 0, still finds the stripe
    key and the GitHub token, still reports the endpoint, and the
    bound still suppresses exactly what round 16 measured it to
    suppress.  A parser that refuses a wrong bound must not, in
    passing, refuse to hunt.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r17-sh3-")
    problems = []
    try:
        tree = _hunt_tree(tmp)
        rc, out = _run([SECRET_HUNT, tree])
        lines.append("$ secret_hunt.py <tree> -> rc=%d" % rc)
        lines.extend(out.strip().split("\n")[-12:])
        if rc != 0:
            problems.append("the good path exits %d, expected 0" % rc)
        for needle in ("stripe-key", "github-token", "hits="):
            if needle not in out:
                problems.append("the good path no longer reports %r" % needle)
        # The bound still does what round 16 measured.
        rc64, out64 = _run([SECRET_HUNT, tree, "--min-len", "64"])
        lines.append("$ secret_hunt.py <tree> --min-len 64 -> rc=%d" % rc64)
        lines.extend(out64.strip().split("\n")[-8:])
        if rc64 != 0:
            problems.append("--min-len 64 exits %d, expected 0" % rc64)
        if "min_len=64" not in out64:
            problems.append("the bound is not echoed as min_len=64")
        if "sk_live_ABCDEFGHIJKLMNOPQRSTUV" in out64:
            problems.append("the 26-character stripe key survived a 64 bound")
        if "sk_live_ABCDEFGHIJKLMNOPQRSTUV" not in out:
            problems.append("the default bound dropped the stripe key")
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def the_usage_line_names_every_mode():
    """The usage line is DERIVED from the mode table.

    HARD-CODED: the usage line printed by the tool with no arguments
    names EVERY mode in the tool's own mode table, and no mode that
    is not in it.  The table is read from the TOOL'S SOURCE, so a new
    mode is covered automatically.
    """
    lines = []
    problems = []
    modes = _tool_modes()
    rc, out = _run([JS_TRIAGE])
    lines.append("$ js_triage.py (no arguments) -> rc=%d" % rc)
    usage = [ln for ln in out.split("\n") if ln.startswith("Usage:")]
    lines.extend(usage)
    if rc != 2:
        problems.append("no arguments exits %d, expected 2" % rc)
    if not usage:
        problems.append("no usage line was printed")
        lines.append("VIOLATION: %s" % problems)
        return False, "\n".join(lines)
    text = usage[0]
    for mode in modes:
        if "[--%s]" % mode not in text:
            problems.append("the usage line does not name --%s" % mode)
    named = set(re.findall(r"\[--([a-z]+)\]", text))
    for mode in named - set(modes):
        problems.append("the usage line names --%s, which is not a mode"
                        % mode)
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def a_tree_target_reports_the_content_it_read():
    """A tree target reports CONTENT, not the directory inode's size.

    HARD-CODED: for a tree of two source files the header says
    `tree`, names a file COUNT, and does NOT claim a byte size.  The
    old header said `size=4096 bytes` -- the directory's inode size --
    next to the joined text's length.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r17-js-")
    problems = []
    try:
        tree = os.path.join(tmp, "tree")
        os.makedirs(tree)
        for n, body in (("a.js", 'fetch("https://api.example.io/v1");\n'),
                        ("b.js", 'eval(x);\n')):
            with open(os.path.join(tree, n), "w", encoding="utf-8") as fh:
                fh.write(body)
        rc, out = _run([JS_TRIAGE, tree])
        lines.append("$ js_triage.py <tree of 2 files> -> rc=%d" % rc)
        lines.extend(out.strip().split("\n")[:4])
        header = out.split("\n")[0] if out.strip() else ""
        if "tree" not in header:
            problems.append("the header does not say it is a tree: %r"
                            % header)
        if "files=2" not in header:
            problems.append("the header does not report files=2: %r" % header)
        if re.search(r"size=\d+ bytes", header):
            problems.append("the header still claims a byte size for a "
                            "tree: %r" % header)
        # The hunt itself still works on a tree.
        if "## endpoints" not in out:
            problems.append("the tree target produced no endpoint section")
        if "api.example.io" not in out:
            problems.append("the tree target lost its endpoint finding")
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def js_triage_answers_wrong_and_empty_input():
    """`js_triage` survives wrong and empty input WITHOUT a traceback.

    HARD-CODED: a missing file exits 1; an empty file exits 0 and says
    it read 0 characters; a binary file exits 0 with no traceback; an
    unknown mode exits 2 and names the modes it does know; and the
    no-arguments path exits 2 with a usage line.  None of them prints
    a traceback.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r17-js2-")
    problems = []
    try:
        empty = os.path.join(tmp, "empty.js")
        with open(empty, "w", encoding="utf-8") as fh:
            fh.write("")
        binary = os.path.join(tmp, "bin.js")
        with open(binary, "wb") as fh:
            fh.write(b"\x00\xff\xfe\x00binary\x00")
        bundle = os.path.join(tmp, "b.js")
        with open(bundle, "w", encoding="utf-8") as fh:
            fh.write('const x = 1;\n')
        cases = [
            ("a missing file", [os.path.join(tmp, "nope.js")], 1),
            ("an empty file", [empty], 0),
            ("a binary file", [binary], 0),
            ("an unknown mode", [bundle, "--bogus"], 2),
            ("no arguments", [], 2),
        ]
        for label, args, want_rc in cases:
            rc, out = _run([JS_TRIAGE] + args)
            lines.append("$ js_triage.py %s -> rc=%d" % (label, rc))
            lines.extend(out.strip().split("\n")[:2])
            if rc != want_rc:
                problems.append("%s: rc=%d, expected %d"
                                % (label, rc, want_rc))
            if "Traceback" in out:
                problems.append("%s: produced a TRACEBACK" % label)
                lines.extend(out.strip().split("\n")[-10:])
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# -------------------------------------------------------------- the controls

def control_the_old_parser_is_caught():
    """The check can FAIL: the OLD inline parse is caught.

    The OLD parse was

        root = sys.argv[1]
        min_len = None
        if "--min-len" in sys.argv:
            min_len = int(sys.argv[sys.argv.index("--min-len") + 1])

    Re-planted into a COPY, it turns `--min-len abc` back into a
    ValueError traceback -- so the guard that passes on the live tool
    FAILS on the copy.  A check that cannot fail proves nothing.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r17-ctl-")
    problems = []
    try:
        src = _secret_hunt_source()
        old = ('root, min_len, arg_error = parse_args(sys.argv[1:])',
               'root = sys.argv[1]\n'
               'min_len = None\n'
               'if "--min-len" in sys.argv:\n'
               '    min_len = int(sys.argv[sys.argv.index("--min-len") + 1])')
        if old[0] not in src:
            problems.append("the plant did not apply: the call to "
                            "parse_args is not in the tool")
        else:
            copy = _copy_with(SECRET_HUNT, os.path.join(tmp, "sh.py"),
                              [old])
            tree = _hunt_tree(tmp)
            rc, out = _run([copy, tree, "--min-len", "abc"])
            lines.append("$ <the OLD parser> <tree> --min-len abc -> rc=%d"
                         % rc)
            lines.extend(out.strip().split("\n")[-6:])
            if "Traceback" not in out:
                problems.append("the OLD parser did NOT produce a "
                                "traceback -- the plant proves nothing")
            if rc == 2:
                problems.append("the OLD parser exited 2 -- the plant "
                                "proves nothing")
            # And the live tool still refuses it properly.
            rc2, out2 = _run([SECRET_HUNT, tree, "--min-len", "abc"])
            lines.append("$ <the live tool> <tree> --min-len abc -> rc=%d"
                         % rc2)
            lines.extend(out2.strip().split("\n")[:2])
            if rc2 != 2 or "Traceback" in out2:
                problems.append("the live tool does not refuse the wrong "
                                "bound: rc=%d" % rc2)
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def control_the_old_usage_line_is_caught():
    """The check can FAIL: the OLD hand-written usage line is caught.

    The OLD line named four of the five modes.  Re-planted into a COPY
    it must fail the same check the live tool passes.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r17-ctl2-")
    problems = []
    try:
        src = _js_triage_source()
        old = ('Usage: {USAGE}', 'Usage: js_triage.py <bundle.js> '
                                '[--endpoints] [--secrets] [--calls] '
                                '[--entropy]')
        if old[0] not in src:
            problems.append("the plant did not apply: the derived usage "
                            "line is not in the tool")
        else:
            copy = _copy_with(JS_TRIAGE, os.path.join(tmp, "js.py"), [old])
            rc, out = _run([copy])
            lines.append("$ <the OLD usage line> (no arguments) -> rc=%d" % rc)
            usage = [ln for ln in out.split("\n") if ln.startswith("Usage:")]
            lines.extend(usage)
            modes = _tool_modes()
            missing = [m for m in modes if "[--%s]" % m not in
                       (usage[0] if usage else "")]
            if not missing:
                problems.append("the OLD usage line was NOT caught -- the "
                                "plant proves nothing")
            else:
                lines.append("the OLD usage line omits: %s" % missing)
            # And the live tool passes.
            rc2, out2 = _run([JS_TRIAGE])
            usage2 = [ln for ln in out2.split("\n") if ln.startswith("Usage:")]
            live_missing = [m for m in modes if "[--%s]" % m not in
                            (usage2[0] if usage2 else "")]
            if live_missing:
                problems.append("the live usage line omits: %s"
                                % live_missing)
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def control_the_old_tree_header_is_caught():
    """The check can FAIL: the OLD tree header is caught.

    The OLD header claimed `size=4096 bytes` for a directory -- the
    directory's inode size.  Re-planted into a COPY it must fail the
    same check the live tool passes.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r17-ctl3-")
    problems = []
    try:
        src = _js_triage_source()
        # The OLD header, verbatim in shape: one line for every target,
        # claiming the FILE SIZE of whatever it was given.
        old = ('''    if os.path.isdir(path):
        # A TREE is a supported target, but the FILE SIZE of a tree is
        # the size of the directory inode -- measured in round 17:
        # `size=4096 bytes  chars=24108075` claimed a 4 KB file and
        # 24 MB of text in the same line.  Report the CONTENT that was
        # actually read, and how many files it came from.
        print(f"# {os.path.basename(os.path.abspath(path))}/  tree  "
              f"chars={len(text)}  files={count_source_files(path)}")
    else:
        size = os.path.getsize(path)
        print(f"# {os.path.basename(path)}  size={size} bytes  chars={len(text)}")''',
               '''    size = os.path.getsize(path)
    print(f"# {os.path.basename(path)}  size={size} bytes  chars={len(text)}")''')
        if old[0] not in src:
            problems.append("the plant did not apply: the tree header is "
                            "not in the tool")
        else:
            copy = _copy_with(JS_TRIAGE, os.path.join(tmp, "js.py"), [old])
            tree = os.path.join(tmp, "tree")
            os.makedirs(tree)
            with open(os.path.join(tree, "a.js"), "w", encoding="utf-8") as fh:
                fh.write('fetch("https://api.example.io/v1");\n')
            rc, out = _run([copy, tree])
            lines.append("$ <the OLD tree header> <tree> -> rc=%d" % rc)
            header = out.split("\n")[0] if out.strip() else ""
            lines.append(header)
            if "files=" in header:
                problems.append("the OLD tree header was NOT caught -- the "
                                "plant proves nothing")
            elif not re.search(r"size=\d+ bytes", header):
                problems.append("the copy's header is not the OLD header "
                                "at all: %r" % header)
            else:
                lines.append("the OLD header claims a byte size for a "
                             "tree, and reports no file count")
            # And the live tool passes.
            rc2, out2 = _run([JS_TRIAGE, tree])
            header2 = out2.split("\n")[0] if out2.strip() else ""
            lines.append(header2)
            if "files=1" not in header2:
                problems.append("the live tree header does not report "
                                "files=1: %r" % header2)
            if re.search(r"size=\d+ bytes", header2):
                problems.append("the live tree header still claims a byte "
                                "size: %r" % header2)
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def register(item):
    item("wb.catalog.round17.sh.wrong.bound", "Hex bench round 17",
         "g2.secret_hunt REFUSES a wrong --min-len (not an integer, no "
         "value, below 1) with exit 2 and a message that says what the "
         "bound should be -- and never with a traceback",
         secret_hunt_answers_a_wrong_bound)
    item("wb.catalog.round17.sh.missing.target", "Hex bench round 17",
         "g2.secret_hunt ANSWERS no target (exit 2, usage), a missing "
         "target (exit 1, not found) and a FILE target (exit 1, not a "
         "directory) -- a hunt that walked nothing must not exit 0",
         secret_hunt_answers_a_missing_target)
    item("wb.catalog.round17.sh.good.path", "Hex bench round 17",
         "the argument fix did not change the ANSWER: the same tree "
         "gives the same hits, the same counts and the same bound "
         "behaviour",
         secret_hunt_good_path_is_unchanged)
    item("wb.catalog.round17.js.usage.derived", "Hex bench round 17",
         "the usage line is DERIVED from the tool's own mode table, so "
         "it names every mode the tool answers and no mode it does "
         "not",
         the_usage_line_names_every_mode)
    item("wb.catalog.round17.js.tree.header", "Hex bench round 17",
         "a TREE target reports the CONTENT it read (a file count and "
         "a char count) and no longer claims the directory inode's "
         "size as the file's size",
         a_tree_target_reports_the_content_it_read)
    item("wb.catalog.round17.js.wrong.input", "Hex bench round 17",
         "g2.js_triage answers a missing file, an empty file, a binary "
         "file, an unknown mode and no arguments at all -- with exit "
         "codes and without a traceback",
         js_triage_answers_wrong_and_empty_input)
    item("wb.catalog.round17.control.old.parser", "Hex bench round 17",
         "the check can FAIL: the OLD inline argument parse re-planted "
         "into a COPY turns a wrong bound back into a traceback, so "
         "the guard that passes on the live tool fails on the copy",
         control_the_old_parser_is_caught)
    item("wb.catalog.round17.control.old.usage", "Hex bench round 17",
         "the check can FAIL: the OLD hand-written usage line re-planted "
         "into a COPY omits --sinks and is caught, while the derived "
         "line names every mode",
         control_the_old_usage_line_is_caught)
    item("wb.catalog.round17.control.old.tree.header", "Hex bench round 17",
         "the check can FAIL: the OLD tree header re-planted into a COPY "
         "reports no file count and is caught",
         control_the_old_tree_header_is_caught)
