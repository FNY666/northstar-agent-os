#!/usr/bin/env python3
"""G3 control: the decompiled code must behave like the upstream source.

WHAT THIS IS FOR
----------------
Proposal P29 (notes/round4-diva-gates.md): a G3 finding that came out of
jadx is only a finding about the SAMPLE if the decompiler recovered the
behaviour the source has.  Otherwise the finding may be a decompiler
artefact -- a mis-inlined call, a folded constant, a dropped branch --
and reporting it as "the app does X" is a false claim about the app.

So G3 must carry a CONTROL: compare the decompiled output against the
upstream source and say, per file, whether the difference is behavioural
or not.  The comparison is TOKEN-LEVEL (string literals + call names),
because that is the layer where behaviour lives: the literals are the
data, the call names are the operations.  Local variable names, ordering,
comments and types are NOT behaviour and are deliberately not compared.

THE THREE VERDICTS
------------------
  MATCH          -- the decompiled file carries every literal and every
                    call name the source carries, and adds no call the
                    source does not have.  The decompiler recovered the
                    behaviour.
  FOLDED         -- the difference is CONSTANT FOLDING: the source
                    builds a string by concatenation and the DEX holds
                    one folded literal.  The decompiled literal CONTAINS
                    the source's pieces, so the behaviour is the same.
                    This is a difference in FORM, not in BEHAVIOUR.
  DIFFERENT      -- the difference is not explainable as folding.  The
                    decompiled code may do something the source does not
                    (or omit something it does).  This is the verdict
                    that must stop a finding being published as fact.

The distinction between FOLDED and DIFFERENT is the whole point of the
control, so it is decided by a rule that is checkable, not by taste:

    a decompiled literal L is EXPLAINED BY the source's literals when
    every source literal that is missing from the decompiled side occurs,
    as a contiguous substring, inside L.

That rule is symmetric and mechanical.  It is also falsifiable, which
matters more: the regression test for this tool plants a difference that
is NOT folding (a changed literal) and requires the tool to call it
DIFFERENT, and plants a real fold and requires it to call it FOLDED.

WHAT IS NOT COMPARED, AND WHY
-----------------------------
  * comments -- the source carries a licence header, the decompiler
    does not.  Comments are not behaviour.
  * local variable names -- jadx renames them (`pwd` -> `editText2`).
    Names are not behaviour.
  * declarations, types, casts, imports -- not behaviour.
  * the generated R.java -- it has no upstream counterpart and is
    reported as GENERATED, not as a difference.

HOW TO USE IT
-------------
  python3 tools/g3_source_control.py --decompiled <jadx sources dir> \
      --source <upstream java dir> [--json out.json]

Exit code is 0 when every file is MATCH or FOLDED, and 1 when at least
one file is DIFFERENT -- so the control can gate a run.  GENERATED files
never make it DIFFERENT.

Exit codes:
  0    -> exit 0   every file is MATCH or FOLDED
  1    -> exit 1   a file is DIFFERENT
  2    -> exit 2   a required argument is missing, or a required tree
                    does not exist

A MISSING TREE IS NOT AN EMPTY TREE
-----------------------------------
MEASURED 2026-12-14 (round 20): neither tree was checked for
existence, so a `--decompiled` or `--source` that does not exist
produced

    compared: 0 file(s)
    VERDICT: FAIL -- the control compared NOTHING, so it verified nothing

and exited 1 -- the SAME output as two EMPTY BUT EXISTING trees, and
the SAME exit code as a genuine DIFFERENT verdict.  Three different
facts, one answer: "the trees are missing", "the trees are empty", and
"the files differ".

MEASURED 2026-12-14 (round 20): `--source` is `params["source_dir"]`
in the platform's own adapter -- a caller-typed path passed STRAIGHT
through with no existence check -- so this is REACHABLE, not a CLI-only
case.
"""
import argparse
import json
import os
import re
import sys

# ----------------------------------------------------------------- lexer
#
# The comment stripper has to know about string literals, because Java
# source contains "//" INSIDE strings (DIVA's APICreds2Activity has
# "http://payatu.com").  A regex that strips comments without tracking
# strings eats the rest of the line and invents a difference that is not
# there.  That bug was MEASURED (2026-12-10): a first pass with a naive
# regex reported APICreds2Activity as differing when its literals are
# byte-identical on both sides.

_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
_CALL = re.compile(r'([A-Za-z_$][A-Za-z0-9_$]*)\s*\(')

# A name that is a call in one form and a control-flow keyword in the
# other is not a behavioural difference.  These are the ones measured on
# the DIVA sample.
_CALL_NOISE = frozenset((
    "if", "for", "while", "switch", "catch", "return", "new", "super",
    "this", "synchronized", "assert", "throw", "do", "else", "try",
))

# A name followed by '(' that is preceded by one of these is a
# DECLARATION (a constructor or a method header), not a call.
#
# MEASURED (2026-12-10): DIVA's source has an explicit empty
# constructor `public NotesProvider() { }`.  jadx drops it, because the
# DEX has the implicit default constructor.  Counting the declaration
# as a CALL made the source side carry a call the decompiled side did
# not, which is a difference in FORM (the decompiler normalises an
# explicit empty constructor away) and not in BEHAVIOUR.
_MODIFIERS = frozenset((
    "public", "private", "protected", "static", "final", "abstract",
    "synchronized", "native", "strictfp", "default",
))


def strip_comments(text):
    """Remove Java comments WITHOUT touching string or char literals.

    Returns the text with comments replaced by spaces (newlines kept, so
    line numbers survive).
    """
    out = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == '"' or c == "'":
            quote = c
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == quote:
                    j += 1
                    break
                j += 1
            out.append(text[i:j])
            i = j
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            out.append(" ")
            continue
        out.append(c)
        i += 1
    return "".join(out)


def blank_strings(text):
    """Replace the CONTENTS of every string literal with spaces.

    The literal's quotes stay, so the offsets do not move, but nothing
    inside a literal can be mistaken for code.

    MEASURED (2026-12-10): a call-name scan that ran over the raw text
    found a "call" named `notes` in DIVA's NotesProvider -- it is the
    word "notes" inside "CREATE TABLE notes (...)", i.e. inside a
    string.  That invented a call difference and turned a folded file
    into a DIFFERENT one.
    """
    out = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                j += 1
            out.append('"' + " " * (j - i - 2) + '"')
            i = j
            continue
        out.append(c)
        i += 1
    return "".join(out)


def tokens(text):
    """Return (literals, calls) of a Java source text.

    literals -- the set of string-literal CONTENTS (without the quotes).
    calls    -- the set of names that are immediately followed by '(',
                counted ONLY outside string literals, and only when the
                name is not a DECLARATION (see `_MODIFIERS`).
    """
    clean = strip_comments(text)
    literals = set(m.group(1) for m in _STRING.finditer(clean))
    code_only = blank_strings(clean)
    calls = set()
    for m in _CALL.finditer(code_only):
        name = m.group(1)
        if name in _CALL_NOISE:
            continue
        # a declaration is `... <modifiers> Name (` -- if the token
        # before the name is a modifier, it is a declaration.
        before = code_only[:m.start(1)].rstrip()
        last = before.split()[-1] if before.split() else ""
        if last in _MODIFIERS:
            continue
        calls.add(name)
    return literals, calls


# ------------------------------------------------------------- folding
#
# "Is this decompiled literal explained by the source's literals?"
#
# The rule is a RECONSTRUCTION test, not a containment test:
#
#     the decompiled literal d is FOLDED-FROM the source literals
#     when d can be written as the concatenation of some of the
#     source's literals, in some order, with separators between them.
#
# The compiler folds `"a" + "b"` into "ab" and `"a" + ", " + "b"` into
# "a, b".  So the folded result is the source's pieces JOINED BY the
# separators that were between them.  Reconstructing it means: walk the
# decompiled literal left to right, and at each step consume either a
# source literal or a separator, until the whole thing is consumed.
#
# Containment alone is NOT enough, and the difference matters:
#
#     source     "p4ssw0rd"          decompiled  "p4ssw0rd2"
#
# "p4ssw0rd" is a substring of "p4ssw0rd2", so a containment test calls
# this FOLDED -- and then a CHANGED SECRET would be published as a
# faithful decompilation.  A reconstruction test cannot consume the
# trailing "2", so the literal is not explained and the file is
# DIFFERENT.  This is the difference between a control that has teeth
# and one that does not, and the regression test plants exactly this.

def _reconstructs(decompiled_literal, source_literals):
    """Can `decompiled_literal` be built from `source_literals`?

    Returns the SET of source literals used, or None when the
    decompiled literal cannot be built from them.

    Every character of the decompiled literal must be inside a consumed
    source literal.  There is no free-form separator: a gap is a
    character the source did not account for, and a gap means the
    decompiled literal is NOT the source's.

    MEASURED (2026-12-10): a first version of this function allowed any
    run of characters BETWEEN pieces as a separator and treated the
    leftovers as harmless.  That made "p4ssw0rd2" reconstruct from
    "p4ssw0rd" (the trailing "2" was read as a separator), so a CHANGED
    secret came out FOLDED.  The gap rule is what makes the control
    have teeth -- and the regression test plants exactly that case.
    """
    if not source_literals:
        return None
    pieces = sorted((p for p in source_literals if p), key=len, reverse=True)
    i = 0
    n = len(decompiled_literal)
    used = set()
    while i < n:
        for p in pieces:
            if decompiled_literal.startswith(p, i):
                i += len(p)
                used.add(p)
                break
        else:
            # no source literal covers this character -- it is a gap.
            return None
    return used or None


def _fold_explains_all(missing_source, extra_decompiled, all_source):
    """Is the whole difference explainable as constant folding?

    missing_source -- source literals with no match in the decompiled side
    extra_decompiled -- decompiled literals with no match in the source
    all_source -- EVERY source literal

    Folding holds when:
      * every extra decompiled literal is reconstructible from the
        source's literals, and
      * the source literals used by those reconstructions cover every
        missing source literal.

    The second condition is what stops a genuinely changed literal from
    being waved through as "folding".  The first is what stops a NEW
    literal in the decompiled code -- a hardcoded secret that is not in
    the source, a different URL -- from being waved through either.
    """
    if not extra_decompiled:
        return False
    used = set()
    for d in extra_decompiled:
        got = _reconstructs(d, all_source)
        if got is None:
            return False
        used |= got
    if missing_source:
        return set(missing_source).issubset(used)
    # Nothing was missing: every extra literal still had to be
    # reconstructible, which is what the loop above checked.
    return True


# --------------------------------------------------------------- diff

def _dropped_empty_constructors(source_text, decompiled_text):
    """Constructor names the source declares with an EMPTY body.

    jadx does not emit an explicit constructor that the source wrote as
    `public A() { }` -- the DEX holds the implicit default constructor,
    so there is nothing to decompile.  That is a difference in FORM: the
    class still has the same constructor and the same behaviour.

    A constructor WITH A BODY is not in this set: the body does
    something, and if the decompiled side does not have it, the
    behaviour really is missing.

    MEASURED (2026-12-10): DIVA's NotesProvider has an explicit empty
    `public NotesProvider() { }` and jadx drops it, which made the
    control report a dropped call.  The rule is only applied when the
    decompiled side does NOT have the call at all -- if the decompiled
    side has it, it is not dropped and nothing is excused.
    """
    out = set()
    clean = strip_comments(source_text)
    code_only = blank_strings(clean)
    for m in re.finditer(
            r'\b(?:public|private|protected)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*'
            r'\(\s*\)\s*\{', code_only):
        name = m.group(1)
        # find the matching closing brace of the body
        depth = 0
        i = code_only.index("{", m.end() - 1)
        start = i
        while i < len(code_only):
            if code_only[i] == "{":
                depth += 1
            elif code_only[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        body = code_only[start + 1:i]
        if body.strip():
            continue          # a constructor with a body is not excused
        # is the call present on the decompiled side?
        _, d_call = tokens(decompiled_text)
        if name not in d_call:
            out.add(name)
    return out


MATCH = "MATCH"
FOLDED = "FOLDED"
DIFFERENT = "DIFFERENT"
GENERATED = "GENERATED"

VERDICTS = (MATCH, FOLDED, DIFFERENT, GENERATED)


def compare_text(source_text, decompiled_text):
    """Compare two Java texts and return a verdict dict.

    The verdict dict is a pure function of the two texts -- no
    timestamps, no paths -- so it can be compared byte for byte.
    """
    s_lit, s_call = tokens(source_text)
    d_lit, d_call = tokens(decompiled_text)

    missing_lit = sorted(s_lit - d_lit)
    extra_lit = sorted(d_lit - s_lit)
    missing_call = sorted(s_call - d_call)
    extra_call = sorted(d_call - s_call)

    # A call that appears in the source but not in the decompiled code is
    # a dropped operation -- never folding.  A call that appears only in
    # the decompiled code is an added operation -- also never folding.
    #
    # EXCEPT: an explicit empty constructor.  jadx drops `public A() { }`
    # because the DEX holds the implicit default constructor, so the
    # source's constructor NAME is a call the decompiled side does not
    # have -- and that is a difference in FORM, not in BEHAVIOUR.  The
    # constructor is identified by being a DECLARATION on the source
    # side (a modifier followed by the name and '(') with an EMPTY
    # body.  A constructor with a BODY is a real difference: the body
    # does something the decompiled side does not.
    dropped_ctors = _dropped_empty_constructors(source_text, decompiled_text)
    real_missing_call = [c for c in missing_call if c not in dropped_ctors]

    folded = _fold_explains_all(missing_lit, extra_lit, s_lit)
    if real_missing_call or extra_call:
        folded = False

    if not (missing_lit or extra_lit or real_missing_call or extra_call):
        verdict = MATCH
    elif folded:
        verdict = FOLDED
    else:
        verdict = DIFFERENT

    return {
        "verdict": verdict,
        "missing_literals": missing_lit,
        "extra_literals": extra_lit,
        "missing_calls": real_missing_call,
        "extra_calls": extra_call,
        "dropped_constructors": sorted(dropped_ctors),
    }


def compare_files(source_path, decompiled_path):
    """Compare two Java files; returns the verdict dict."""
    with open(source_path, "r", errors="replace") as fh:
        s = fh.read()
    with open(decompiled_path, "r", errors="replace") as fh:
        d = fh.read()
    return compare_text(s, d)


# ------------------------------------------------------------- the run

def _java_files(directory):
    """Map class name -> path for every .java file in `directory`."""
    out = {}
    if not os.path.isdir(directory):
        return out
    for root, _dirs, files in os.walk(directory):
        for f in files:
            if not f.endswith(".java"):
                continue
            out[f[:-len(".java")]] = os.path.join(root, f)
    return out


def run_control(decompiled_dir, source_dir):
    """Run the control over a directory pair.

    Returns a report dict:
      files       -- every file considered
      compared    -- files present on BOTH sides
      verdicts    -- {"MATCH": n, "FOLDED": n, "DIFFERENT": n, "GENERATED": n}
      differences -- the DIFFERENT files, with their evidence
      missing     -- upstream files with no decompiled counterpart
      ok          -- True when no file is DIFFERENT
    """
    dec = _java_files(decompiled_dir)
    src = _java_files(source_dir)

    files = []
    for name in sorted(set(dec) | set(src)):
        if name in src and name in dec:
            verdict = compare_files(src[name], dec[name])
            entry = {"name": name, "verdict": verdict["verdict"],
                      "source": src[name], "decompiled": dec[name]}
            if verdict["verdict"] == DIFFERENT:
                entry["evidence"] = {
                    "missing_literals": verdict["missing_literals"],
                    "extra_literals": verdict["extra_literals"],
                    "missing_calls": verdict["missing_calls"],
                    "extra_calls": verdict["extra_calls"],
                }
        elif name in dec:
            entry = {"name": name, "verdict": GENERATED,
                     "source": None, "decompiled": dec[name]}
        else:
            entry = {"name": name, "verdict": "MISSING",
                     "source": src[name], "decompiled": None}
        files.append(entry)

    counts = dict((v, 0) for v in VERDICTS)
    counts["MISSING"] = 0
    for e in files:
        counts[e["verdict"]] = counts.get(e["verdict"], 0) + 1

    differences = [e for e in files if e["verdict"] == DIFFERENT]
    missing = [e for e in files if e["verdict"] == "MISSING"]

    compared = sum(1 for e in files
                   if e["verdict"] in (MATCH, FOLDED, DIFFERENT))

    # A control that compares NOTHING is not a control.  Without this,
    # pointing the tool at a directory that does not exist (or at an
    # empty one) reports "PASS -- the decompiled code carries the
    # source's behaviour", which launders "we did not check" into "we
    # checked and it is fine".  That is worse than no control at all.
    #
    # MEASURED (2026-12-10): the first version of this tool DID report
    # PASS on a missing directory, because it compared zero files and
    # found zero differences.
    vacuous = compared == 0

    return {
        "files": files,
        "compared": compared,
        "verdicts": counts,
        "differences": differences,
        "missing": missing,
        "vacuous": vacuous,
        "ok": (not differences) and (not vacuous),
    }


def format_report(report, decompiled_dir, source_dir):
    """Human-readable rendering of a report."""
    lines = []
    lines.append("G3 decompiled-vs-source control")
    lines.append("  decompiled: %s" % decompiled_dir)
    lines.append("  source    : %s" % source_dir)
    lines.append("")
    for e in report["files"]:
        lines.append("  %-34s %s" % (e["name"], e["verdict"]))
    lines.append("")
    for e in report["differences"]:
        lines.append("DIFFERENT: %s" % e["name"])
        ev = e["evidence"]
        for k in ("missing_literals", "extra_literals",
                  "missing_calls", "extra_calls"):
            if ev[k]:
                lines.append("  %-18s %s" % (k, ev[k]))
    lines.append("")
    lines.append("verdicts: %s" % ", ".join(
        "%s=%d" % (k, v) for k, v in sorted(report["verdicts"].items())))
    lines.append("compared: %d file(s)" % report["compared"])
    if report.get("vacuous"):
        lines.append("VERDICT: FAIL -- the control compared NOTHING, so it "
                     "verified nothing")
    elif report["ok"]:
        lines.append("VERDICT: PASS -- the decompiled code carries the "
                     "source's behaviour")
    else:
        lines.append("VERDICT: FAIL -- %d file(s) differ beyond folding"
                     % len(report["differences"]))
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--decompiled", required=True,
                    help="the jadx sources directory")
    ap.add_argument("--source", required=True,
                    help="the upstream java source directory")
    ap.add_argument("--json", default=None,
                    help="also write the report as JSON here")
    args = ap.parse_args(argv)

    if not os.path.isdir(args.decompiled):
        # MEASURED 2026-12-14 (round 20): this was NOT an error -- a
        # missing tree produced the SAME output as an empty tree, and
        # the SAME exit code as a genuine DIFFERENT verdict.
        print("no such decompiled tree: %s" % args.decompiled)
        print("this tool reads a DECOMPILED tree (jadx's sources "
              "directory), not the sample itself")
        return 2
    if not os.path.isdir(args.source):
        # MEASURED 2026-12-14 (round 20): `--source` is
        # `params["source_dir"]` in the platform's own adapter -- a
        # caller-typed path passed straight through.
        print("no such source tree: %s" % args.source)
        print("the upstream java tree is a PARAMETER of this tool; it "
              "lives next to the sample, not inside it")
        return 2
    report = run_control(args.decompiled, args.source)
    print(format_report(report, args.decompiled, args.source))
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
