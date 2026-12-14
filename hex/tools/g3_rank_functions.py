#!/usr/bin/env python3
"""G3 -- the HIGH-VALUE FUNCTION RANKER: read the interesting functions first.

The gap (work/gaps.jsonl):

    G3-high-value-function-ranker
    "High-value function ranker: agent looks at ranked functions first,
     one function one question, instead of full decompilation"

WHAT THIS IS FOR
----------------
An agent handed a whole decompilation will read it top to bottom and
then answer a question about it.  That is the wrong order: most of a
decompiled file is boilerplate, and the function that answers the
question is usually a small minority of it.

The rule this tool enforces is a WORKING ORDER:

    look at the RANKED functions first, one function one question.

Two parts, and both are checkable:

  1. RANKING.  Every function in the sample gets a score built from
     signals that are measurable in the decompiled text -- not from a
     model's opinion of what matters.  The score and its SIGNALS are
     both recorded, so a reader can see WHY a function was ranked.
  2. ONE FUNCTION ONE QUESTION.  The ranked list is presented as a
     WORKLIST: a question may only be attached to ONE function, and a
     function may only carry ONE question.  A worklist that answers the
     same question from four functions is four questions, not one.

The ranking signals are deliberately small and mechanical.  A signal that
needs a model is not a signal -- it is the thing the ranking exists to
avoid.

  crypto_call      the function calls a crypto primitive
  sql_call         the function calls a database API
  network_call     the function calls a network API
  file_io_call     the function calls a file API
  reflection_call  the function calls reflection
  native_call      the function calls a native method
  secret_literal   the function holds a literal that looks like a secret
  url_literal      the function holds a URL literal
  big_method       the function is long enough to hold a logic branch
  entry_point      the function is an exported component entry point

The weights are the tool's, they are recorded in the output, and they
are the same weights every time -- a ranking that changes its weights
between runs is not a ranking.

Usage:
    python3 g3_rank_functions.py --decompiled <jadx sources dir> \
        [--json out.json] [--questions questions.json]

Exit codes:
  0    -> exit 0   the tree was ranked
  2    -> exit 2   a required argument is missing, or the decompiled
                    tree does not exist

A MISSING TREE IS NOT AN EMPTY TREE
-----------------------------------
MEASURED 2026-12-14 (round 20): the tree was never checked for
existence, so a `--decompiled` that does not exist produced

    FUNCTION RANKER -- 0 function(s) in 0 file(s), 0 ranked

and exited 0 -- BYTE FOR BYTE the same output as an EMPTY BUT
EXISTING tree.  The two are different facts: one is "there is nothing
to rank", the other is "there was nothing to read".  A ranker that
cannot tell them apart reports the absence of a target as the absence
of findings.

MEASURED 2026-12-14 (round 20): the tree is the platform's own CASE
TARGET, so this is REACHABLE -- a target path that was mistyped, or a
sample absent on this host, produced a clean-looking empty ranking
rather than the reason.
"""
import json
import os
import re
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE, "tools"))

# The signals and their weights.  Fixed, and written into the output, so
# a reader can see the rule that produced the order.
SIGNALS = {
    "crypto_call": (3.0, ("getInstance", "Cipher", "SecretKeySpec",
                          "MessageDigest", "Mac", "KeyGenerator",
                          "encrypt", "decrypt")),
    "sql_call": (3.0, ("rawQuery", "execSQL", "query", "insert",
                       "update", "delete", "ContentValues", "SQLiteDatabase",
                       "getWritableDatabase", "getReadableDatabase")),
    "network_call": (3.0, ("HttpURLConnection", "openConnection",
                           "getInputStream", "HttpClient", "URLConnection",
                           "HttpRequest", "OkHttpClient")),
    "file_io_call": (2.0, ("openFileInput", "openFileOutput",
                           "FileInputStream", "FileOutputStream",
                           "FileWriter", "FileReader", "createTempFile",
                           "getExternalFilesDir", "getCacheDir",
                           "getFilesDir", "SharedPreferences")),
    "reflection_call": (2.0, ("forName", "getMethod", "invoke",
                              "getDeclaredField", "newInstance")),
    "native_call": (2.0, ("loadLibrary", "System.load", "native ",
                          "System.loadLibrary")),
    # A native method reached THROUGH A FIELD -- `this.djni.access(...)`.
    # The class name is not in the text, so a needle list of class names
    # never sees it.  What is in the text is the CALL ON A FIELD, so
    # that is the needle.
    "native_field_call": (2.0, (".access(", ".encrypt(", ".decrypt(",
                             ".check(", ".verify(")),
    "log_call": (1.5, ("Log.e", "Log.d", "Log.i", "Log.w",
                       "println(", "System.out")),
    # A WebView that loads a URL the app did not verify -- the URI
    # scheme challenge.  The call is `loadUrl`, and the fact that the
    # URL comes from the user's input is visible in the same body.
    "webview_call": (2.0, ("loadUrl", "addJavascriptInterface",
                           "setJavaScriptEnabled", "evaluateJavascript",
                           "WebView")),
    "pii_literal": (2.5, ()),
    "secret_literal": (2.5, ()),
    "url_literal": (2.0, ()),
    "big_method": (1.0, ()),
    "entry_point": (1.5, ()),
}

# The literal shapes that score as a secret.  Deliberately conservative:
# a ranking that flags every string is a ranking that ranks nothing.
#
# Two detectors, because one is not enough:
#
#   KEYWORD  -- the literal names itself: "password", "api_key", ...
#   KEYSHAPED -- the literal LOOKS like a key: long, mixed character
#               classes, high entropy, no spaces.  This is the one that
#               catches the hardcoded secrets, because a hardcoded
#               secret usually does NOT name itself -- DIVA's is
#               "vendorsecretkey", which no keyword matcher finds.
#
# A keyword matcher alone misses exactly the case the ranker exists to
# surface, so the two are ORed.  The KEYSHAPED detector is deliberately
# strict: >= 8 characters, at least one lower and one upper or a digit,
# at least 4 distinct characters, no whitespace, and not a URL.
_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|apikey|token|"
    r"credential|private[_-]?key|access[_-]?key)\b")
_URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"']+")

KEYSHAPED_MIN_LEN = 8
KEYSHAPED_MIN_DISTINCT = 4

# A literal that names SENSITIVE DATA -- a credit card, a PIN, a card
# number.  This is the same idea as the secret detector, one domain over:
# the data is named, but not in a way the secret keyword list holds.
_PII_RE = re.compile(
    r"(?i)(credit ?card|card ?number|cvv|cvc|expiry|exp ?date|"
    r"\bpin\b|social ?security|\bssn\b|\bpassport\b|"
    r"\biban\b|\brouting\b|\baccount\b)")

# A keyword that appears ANYWHERE inside a literal -- not on a word
# boundary.  "vendorsecretkey" names itself in the middle of the word,
# and a word-boundary matcher never sees it.  This is the DIVA case the
# ranker has to surface, so it gets its own detector.
_KEYWORD_ANYWHERE_RE = re.compile(
    r"(?i)(password|passwd|pwd|secret|api[_-]?key|apikey|token|"
    r"credential|private[_-]?key|access[_-]?key)")


def _keyword_anywhere(lit):
    """A literal that contains a secret keyword inside the word."""
    if len(lit) < KEYSHAPED_MIN_LEN:
        return False
    if " " in lit or "\t" in lit or "\n" in lit:
        return False
    if len(set(lit)) < KEYSHAPED_MIN_DISTINCT:
        return False
    return bool(_KEYWORD_ANYWHERE_RE.search(lit))


def _pii(lit):
    """Does the literal name sensitive personal data?"""
    if len(lit) < SECRET_MIN_LEN:
        return False
    return bool(_PII_RE.search(lit))


def _keyshaped(lit):
    """Does the literal look like a hardcoded key?"""
    if len(lit) < KEYSHAPED_MIN_LEN:
        return False
    if " " in lit or "\t" in lit or "\n" in lit:
        return False
    if _URL_RE.search(lit):
        return False
    if not re.match(r"^[\x21-\x7e]+$", lit):
        return False
    if len(set(lit)) < KEYSHAPED_MIN_DISTINCT:
        return False
    has_lower = any(c.islower() for c in lit)
    has_upper = any(c.isupper() for c in lit)
    has_digit = any(c.isdigit() for c in lit)
    if not (has_lower and (has_upper or has_digit)):
        return False
    # A dotted or slashed path is a path, not a key.
    if lit.count(".") > 2 or "/" in lit:
        return False
    return True

# A method longer than this many lines counts as a big method.
BIG_METHOD_LINES = 20

# A secret literal needs at least this many characters after the
# keyword, or it is a label rather than a secret.
SECRET_MIN_LEN = 6


def _java_files(directory):
    """Every .java file under `directory`, sorted."""
    out = []
    if not os.path.isdir(directory):
        return out
    for root, _dirs, files in os.walk(directory):
        for f in sorted(files):
            if f.endswith(".java"):
                out.append(os.path.join(root, f))
    return sorted(out)


_METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?:@\w+\s*)*(?:public|protected|private|static|final|"
    r"abstract|synchronized|native|transient|volatile|strictfp|\s)*"
    r"[\w<>\[\],. ?]+\s+(\w+)\s*\([^)]*\)\s*(?:throws [\w, .]+)?\{")
_LITERAL_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


_CLASS_RE = re.compile(
    r"(?m)^[ \t]*(?:public |protected |private |static |final |abstract )*"
    r"class\s+(\w+)")


def _matching_brace(text, start):
    """The offset just past the '}' that closes the '{' at `start`."""
    depth = 0
    i = start
    in_str = False
    esc = False
    in_line_comment = False
    in_block_comment = False
    while i < len(text):
        c = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if in_line_comment:
            if c == "\n":
                in_line_comment = False
        elif in_block_comment:
            if c == "*" and nxt == "/":
                in_block_comment = False
                i += 1
        elif in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        else:
            if c == "/" and nxt == "/":
                in_line_comment = True
                i += 1
            elif c == "/" and nxt == "*":
                in_block_comment = True
                i += 1
            elif c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return i + 1
        i += 1
    return len(text)


def _enclosing_classes(text):
    """Every class declaration with the SPAN of its body.

    A java file may hold NESTED classes -- an inner class, an anonymous
    one.  A method of a nested class belongs to THAT class, and
    attributing it to the file's name is a defect: it makes two
    different methods look like the same one, and it puts the nested
    class's signals on the outer class's score.

    The span is what makes the attribution right.  "the last class
    declared before the method" is wrong for a nested class: every
    method of the OUTER class that comes after the nested declaration
    would be attributed to the nested one.  So the enclosing class is
    the one whose body SPAN contains the method and whose span is the
    SMALLEST such span -- the innermost one.
    """
    out = []
    for m in _CLASS_RE.finditer(text):
        brace = text.find("{", m.end())
        if brace < 0:
            end = len(text)
        else:
            end = _matching_brace(text, brace)
        out.append((m.group(1), m.start(), end))
    return out


def _methods(text):
    """Split a java text into methods.

    Each method is (class, name, body_text, start_line).  The body is
    the text from the opening brace to its matching close, counted with
    a simple depth counter so a brace inside a string literal does not
    confuse it.
    """
    out = []
    classes = _enclosing_classes(text)
    for m in _METHOD_RE.finditer(text):
        name = m.group(1)
        if name in ("if", "for", "while", "switch", "catch", "synchronized"):
            continue
        # the INNERMOST class whose body span contains the method
        cls = None
        best = None
        for cname, cstart, cend in classes:
            if cstart <= m.start() < cend:
                if best is None or (cend - cstart) < (best[1] - best[0]):
                    best = (cstart, cend)
                    cls = cname
        start = text.find("{", m.end() - 1)
        if start < 0:
            continue
        depth = 0
        i = start
        in_str = False
        esc = False
        while i < len(text):
            c = text[i]
            if in_str:
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == '"':
                    in_str = False
            else:
                if c == '"':
                    in_str = True
                elif c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        break
            i += 1
        body = text[start:i + 1]
        line = text.count("\n", 0, m.start()) + 1
        out.append((cls, name, body, line))
    return out


def _literals(body):
    return [m.group(1) for m in _LITERAL_RE.finditer(body)]


def _signals_for(name, body, entry_names):
    """The signals a method fires, and their contribution."""
    fired = []
    lits = _literals(body)
    for lit in lits:
        if ((_SECRET_RE.search(lit) and len(lit) >= SECRET_MIN_LEN)
                or _keyword_anywhere(lit)
                or _keyshaped(lit)):
            fired.append("secret_literal")
            break
    for lit in lits:
        if _URL_RE.search(lit):
            fired.append("url_literal")
            break
    for lit in lits:
        if _pii(lit):
            fired.append("pii_literal")
            break
    if body.count("\n") >= BIG_METHOD_LINES:
        fired.append("big_method")
    if name in entry_names:
        fired.append("entry_point")
    for sig, (_w, needles) in SIGNALS.items():
        if sig in ("secret_literal", "url_literal", "pii_literal",
                   "big_method", "entry_point"):
            continue
        for needle in needles:
            if needle in body:
                fired.append(sig)
                break
    # keep the order stable and the list unique
    seen = set()
    ordered = []
    for s in fired:
        if s not in seen:
            seen.add(s)
            ordered.append(s)
    return ordered


def _entry_point_names(files):
    """The names that are exported component entry points.

    An entry point is a method whose name matches a component in the
    manifest -- but the manifest is not always available, so the
    fallback is the Android naming convention: a public no-argument
    method in a class whose name ends in Activity, Service, Receiver or
    Provider.
    """
    names = set()
    for _path, text in files:
        for name in re.findall(
                r'(?m)^\s*public\s+class\s+(\w*(?:Activity|Service|'
                r'Receiver|Provider))\b', text):
            names.add("onCreate")
    return names


def rank(decompiled_dir):
    """Rank every function in the tree.  Returns the report dict."""
    paths = _java_files(decompiled_dir)
    files = []
    for p in paths:
        with open(p, errors="replace") as fh:
            files.append((p, fh.read()))

    entry_names = _entry_point_names(files)

    entries = []
    for path, text in files:
        rel = os.path.relpath(path, decompiled_dir)
        outer = os.path.basename(path)[:-5]
        for cls, name, body, line in _methods(text):
            cls = cls or outer
            fired = _signals_for(name, body, entry_names)
            score = sum(SIGNALS[s][0] for s in fired)
            entries.append({
                "class": cls,
                "method": name,
                "file": rel,
                "line": line,
                "score": round(score, 3),
                "signals": fired,
            })

    # The order is by score, then by location, so it is DETERMINISTIC.
    entries.sort(key=lambda e: (-e["score"], e["file"], e["line"],
                                e["method"]))
    for i, e in enumerate(entries):
        e["rank"] = i + 1

    ranked = [e for e in entries if e["score"] > 0]
    return {
        "decompiled": decompiled_dir,
        "files": len(files),
        "functions": len(entries),
        "ranked": len(ranked),
        "weights": dict((k, v[0]) for k, v in SIGNALS.items()),
        "entries": entries,
        "order": [e["class"] + "." + e["method"] for e in ranked],
    }


# ------------------------------------------------- one function one question

def build_worklist(report, questions):
    """Attach at most ONE question to at most ONE function.

    `questions` is a list of {question, function} records.  Two rules,
    both enforced here:

      * a question may only be attached to a function that is RANKED --
        an unranked function has no evidence behind it, so a question
        about it is not yet a question worth asking;
      * a function may carry only ONE question, and a question only ONE
        function.

    A question that cannot be attached is NOT dropped: it is reported as
    unattached, with the reason.  Dropping it would make the worklist
    look complete.
    """
    ranked = set(report.get("order", []))
    by_name = dict((e["class"] + "." + e["method"], e) for e in report["entries"])

    used_functions = {}
    used_questions = set()
    attached = []
    unattached = []

    for q in questions or []:
        if not isinstance(q, dict):
            unattached.append({"question": repr(q), "function": "",
                               "reason": "the question is not a record"})
            continue
        text = q.get("question", "")
        fn = q.get("function", "")
        if text in used_questions:
            unattached.append({"question": text, "function": fn,
                               "reason": "the question is already asked"})
            continue
        if fn in used_functions:
            unattached.append({"question": text, "function": fn,
                               "reason": "the function already carries a "
                                         "question"})
            continue
        if fn not in ranked:
            unattached.append({"question": text, "function": fn,
                               "reason": "the function is not ranked, so "
                                         "there is no evidence behind it"})
            continue
        if fn not in by_name:
            unattached.append({"question": text, "function": fn,
                               "reason": "the function is not in the "
                                         "report"})
            continue
        used_questions.add(text)
        used_functions[fn] = text
        attached.append({"question": text, "function": fn,
                         "score": by_name[fn]["score"],
                         "signals": by_name[fn]["signals"],
                         "rank": by_name[fn]["rank"]})

    return {"attached": attached, "unattached": unattached,
            "ok": not unattached and bool(attached),
            "functions_used": len(used_functions),
            "questions_used": len(used_questions)}


def format_report(report):
    lines = ["FUNCTION RANKER -- %d function(s) in %d file(s), %d ranked"
             % (report["functions"], report["files"], report["ranked"])]
    lines.append("weights: %s" % ", ".join(
        "%s=%s" % (k, v) for k, v in sorted(report["weights"].items())))
    for e in report["entries"]:
        if e["score"] <= 0:
            continue
        lines.append("  #%-3d %-40s %6.2f  %s"
                     % (e["rank"], "%s.%s" % (e["class"], e["method"]),
                        e["score"], ",".join(e["signals"])))
    return "\n".join(lines)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        description="G3 high-value function ranker.")
    ap.add_argument("--decompiled", required=True,
                    help="the decompiled sources tree")
    ap.add_argument("--questions", default=None,
                    help="a JSON file holding the question list")
    ap.add_argument("--json", default=None,
                    help="write the report to this JSON file")
    args = ap.parse_args(argv)

    if not os.path.isdir(args.decompiled):
        # MEASURED 2026-12-14 (round 20): this was NOT an error -- a
        # missing tree produced the SAME output as an empty tree and
        # exited 0.
        print("no such decompiled tree: %s" % args.decompiled)
        print("this tool reads a DECOMPILED tree (jadx's sources "
              "directory), not the sample itself")
        return 2
    report = rank(args.decompiled)
    print(format_report(report))
    if args.questions:
        if not os.path.isfile(args.questions):
            # MEASURED 2026-12-14 (round 20): this was a TRACEBACK.
            print("cannot read the questions file %s: no such file"
                  % args.questions)
            return 2
        try:
            with open(args.questions, encoding="utf-8") as fh:
                questions = json.load(fh)
        except OSError as ex:
            print("cannot read the questions file %s: %s"
                  % (args.questions, ex))
            return 2
        except ValueError as ex:
            print("the questions file %s is not JSON: %s"
                  % (args.questions, ex))
            return 2
        wl = build_worklist(report, questions)
        print("")
        print("WORKLIST -- %d attached, %d unattached"
              % (len(wl["attached"]), len(wl["unattached"])))
        for a in wl["attached"]:
            print("  %s <- %s" % (a["function"], a["question"]))
        for u in wl["unattached"]:
            print("  UNATTACHED: %s (%s)" % (u["question"], u["reason"]))
        report["worklist"] = wl
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=1, sort_keys=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
