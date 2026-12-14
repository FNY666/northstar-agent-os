"""G6 triage copilot: the local model's proposals, decided by
deterministic tools.

The gap (work/gaps.jsonl):

    G6-local-model-triage-copilot
    "Triage copilot: sample first-pass summary + YARA draft + candidate
     ranking via the local uncensored model, every claim verified by a
     deterministic tool before it enters a report"

WHAT IS MEASURED
----------------
Three referees, each against the tool that decides it:

  the summary      -- the claim ledger (tools/g3_claim_ledger.py) must
                      decide every claim; one refuted claim refuses the
                      whole summary.
  the YARA draft   -- the rules must COMPILE, must fire on a planted
                      positive, and must NOT fire on the clean control.
                      A rule that fires on everything detects nothing.
  the ranking      -- the deterministic ranker
                      (tools/g3_rank_functions.py) decides the order;
                      the model may propose which candidates matter
                      but may neither promote a candidate the ranker
                      scored 0 nor reorder what the ranker decided.

The teeth are measured by planting MUTANTS in COPIES of the copilot's
source and requiring each mutant to change the corresponding outcome.

The ranking referee runs against the REAL DIVA decompiled tree
(work/samples/round4/diva/gates/sources, 20 files) -- a real tree, not
a fixture -- so the deterministic order it admits is a real order.  No
live model is used anywhere: the model's proposals arrive as DATA.
"""
import os
import shutil
import sys
import tempfile

from _common import BASE, TOOLS, tool

TOOL = tool("g6_triage_copilot.py")
DIVA = os.path.join(BASE, "work", "samples", "round4", "diva", "gates",
                    "sources")

if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

_CACHE = {}


def _load(path):
    """Import the copilot at `path` (possibly a mutant copy)."""
    key = os.path.abspath(path)
    if key in _CACHE:
        return _CACHE[key]
    import importlib.util
    parent = os.path.dirname(os.path.abspath(path))
    if parent not in sys.path:
        sys.path.insert(0, parent)
    spec = importlib.util.spec_from_file_location("g6_copilot_under_test", key)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    _CACHE[key] = mod
    return mod


def _copilot():
    """The copilot under test.  HEX_COPILOT_UNDER_TEST names a copy."""
    path = os.environ.get("HEX_COPILOT_UNDER_TEST") or TOOL
    if not os.path.isfile(path):
        return None, path
    return _load(path), path


def _tools_copy(tmp):
    """Copy the copilot's siblings into tmp so a mutant can be planted."""
    dst = os.path.join(tmp, "tools")
    os.makedirs(dst, exist_ok=True)
    for name in ("g6_triage_copilot.py", "g3_claim_ledger.py",
                 "g3_rank_functions.py"):
        shutil.copy2(os.path.join(TOOLS, name), os.path.join(dst, name))
    return dst


def _mutate(src, dst, old, new):
    """Patch a COPY of the copilot source.  Never the live file."""
    text = open(src, "r").read()
    if old not in text:
        raise AssertionError("the mutant's anchor is not in the source:\n%s"
                             % old[:200])
    open(dst, "w").write(text.replace(old, new, 1))
    return dst


# ---------------------------------------------------------------- fixtures

def _java_tree(tmp):
    """A tiny decompiled tree with a file the ledger can check."""
    root = os.path.join(tmp, "dec")
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, "Sample.java"), "w") as fh:
        fh.write('public class Sample {\n'
                 '    public static final String KEY = "s3cret-value";\n'
                 '    public void helper() {}\n'
                 '}\n')
    return root


def _good_claims():
    return [{"id": "c1",
             "claim": "the sample contains the literal s3cret-value",
             "file": "Sample.java",
             "check": "literal_present",
             "value": "s3cret-value",
             "asserted": "CONFIRMED"}]


def _bad_claims():
    return [{"id": "c1",
             "claim": "the sample contains the literal not-there-at-all",
             "file": "Sample.java",
             "check": "literal_present",
             "value": "not-there-at-all",
             "asserted": "CONFIRMED"}]


def _binaries(tmp):
    """A planted positive and a clean control for the YARA referee."""
    pos = os.path.join(tmp, "positive.bin")
    with open(pos, "wb") as fh:
        fh.write(b"MZ header and the evil_marker_token inside")
    clean = os.path.join(tmp, "clean.bin")
    with open(clean, "wb") as fh:
        fh.write(b"MZ header and nothing else of interest")
    return pos, clean


GOOD_DRAFT = ('rule evil_marker {\n'
              '    strings:\n'
              '        $a = "evil_marker_token"\n'
              '    condition:\n'
              '        $a\n'
              '}\n')

CATCH_ALL_DRAFT = ('rule catches_everything {\n'
                   '    strings:\n'
                   '        $a = "MZ"\n'
                   '    condition:\n'
                   '        $a\n'
                   '}\n')

BROKEN_DRAFT = 'rule broken {\n    strings:\n        $a =\n    condition:\n'


# ---------------------------------------------------------------- item 1

def summary_referee():
    """The summary's claims are decided by the tool, not the model."""
    lines = []
    cop, path = _copilot()
    if cop is None:
        return False, "%s is missing" % path

    with tempfile.TemporaryDirectory(prefix="g6copilot-sum-") as tmp:
        dec = _java_tree(tmp)

        # ---- a tool-confirmed summary is admitted
        admitted, led = cop.admit_summary(_good_claims(), dec)
        if not led["ok"]:
            return False, ("the ledger over a true claim is not ok: %r"
                           % (led,))
        if not admitted:
            return False, "a tool-confirmed summary was not admitted"
        if not str(led["claims"][0]["decided_by"]).startswith("tool:"):
            return False, ("the claim was not decided by a tool: %r"
                           % (led["claims"][0],))
        lines.append("a tool-confirmed summary is admitted")

        # ---- ONE refuted claim refuses the WHOLE summary
        admitted, led = cop.admit_summary(_bad_claims(), dec)
        if led["ok"]:
            return False, ("a ledger over a false claim claims to be ok: %r"
                           % (led,))
        if admitted:
            return False, ("a refuted summary was still admitted: %r"
                           % (admitted,))
        lines.append("one refuted claim refuses the whole summary")

        # ---- a mixed ledger admits nothing
        mixed = _good_claims() + _bad_claims()
        admitted, led = cop.admit_summary(mixed, dec)
        if led["ok"] or admitted:
            return False, ("a mixed ledger admitted the good claim anyway: %r"
                           % (admitted,))
        lines.append("a mixed ledger admits nothing")

        # ---- no claims at all is not ok
        admitted, led = cop.admit_summary([], dec)
        if led["ok"] or admitted:
            return False, "an empty claim set was admitted"
        lines.append("an empty claim set is not ok")

    return True, "\n".join(lines)


# ---------------------------------------------------------------- item 2

def yara_referee():
    """The YARA draft is a draft until the scanner controls it."""
    lines = []
    cop, path = _copilot()
    if cop is None:
        return False, "%s is missing" % path

    with tempfile.TemporaryDirectory(prefix="g6copilot-yara-") as tmp:
        pos, clean = _binaries(tmp)

        # ---- a controlled draft is admitted
        admitted, verdict = cop.admit_yara_draft(GOOD_DRAFT, [pos], clean)
        if not verdict["ok"]:
            return False, ("a controlled draft was refused: %r" % (verdict,))
        if admitted != ["evil_marker"]:
            return False, ("the admitted rules are %r, not ['evil_marker']"
                           % (admitted,))
        lines.append("a draft that fires on the positive and not on the "
                     "clean control is admitted")

        # ---- a rule that fires on the CLEAN control is refused
        admitted, verdict = cop.admit_yara_draft(CATCH_ALL_DRAFT, [pos],
                                                  clean)
        if verdict["ok"] or admitted:
            return False, ("a catch-all draft was admitted: %r" % (verdict,))
        if not verdict.get("clean_hits"):
            return False, ("the catch-all draft was refused for the wrong "
                           "reason: %r" % (verdict,))
        lines.append("a rule that fires on the clean control is refused")

        # ---- a draft that does not compile is refused
        admitted, verdict = cop.admit_yara_draft(BROKEN_DRAFT, [pos], clean)
        if verdict["ok"] or admitted:
            return False, ("a draft that does not compile was admitted: %r"
                           % (verdict,))
        lines.append("a draft that does not compile is refused")

        # ---- an EMPTY draft is refused
        admitted, verdict = cop.admit_yara_draft("", [pos], clean)
        if verdict["ok"] or admitted:
            return False, "an empty draft was admitted"
        lines.append("an empty draft is refused")

        # ---- a rule that fires on NOTHING is not a detection
        never = ('rule never_fires {\n'
                 '    strings:\n'
                 '        $a = "a_token_that_is_not_in_the_sample"\n'
                 '    condition:\n'
                 '        $a\n'
                 '}\n')
        admitted, verdict = cop.admit_yara_draft(never, [pos], clean)
        if verdict["ok"] or admitted:
            return False, ("a rule that fires on nothing was admitted: %r"
                           % (verdict,))
        lines.append("a rule that fires on no positive is not a detection")

    return True, "\n".join(lines)


# ---------------------------------------------------------------- item 3

def ranking_referee():
    """The deterministic ranker decides the order.

    This runs against the REAL DIVA tree, so the deterministic order is
    a real one.
    """
    lines = []
    cop, path = _copilot()
    if cop is None:
        return False, "%s is missing" % path
    if not os.path.isdir(DIVA):
        return False, "the DIVA decompiled tree is missing: %s" % DIVA

    # ---- what the deterministic ranker says
    admitted, verdict = cop.admit_ranking([], DIVA)
    det_order = verdict["deterministic_order"]
    if len(det_order) < 5:
        return False, ("the deterministic ranker only found %d candidates "
                       "in the DIVA tree; the fixture is not exercising the "
                       "referee" % len(det_order))
    lines.append("the deterministic ranker found %d candidates in the DIVA "
                 "tree" % verdict["deterministic_ranked"])

    # ---- the model's candidates are admitted, in the DETERMINISTIC order
    proposed = [det_order[2], det_order[0]]
    admitted, verdict = cop.admit_ranking(proposed, DIVA)
    if not verdict["ok"]:
        return False, ("the model's real candidates were refused: %r"
                       % (verdict,))
    if admitted != [det_order[0], det_order[2]]:
        return False, ("the admitted order is %r, not the deterministic "
                       "order %r -- the model reordered it"
                       % (admitted, [det_order[0], det_order[2]]))
    lines.append("the model's candidates are admitted in the deterministic "
                 "order (the model cannot reorder)")

    # ---- a candidate the ranker scored 0 is refused
    zero = _a_zero_scored(cop, DIVA, det_order)
    if zero is None:
        return False, ("no zero-scored candidate could be found in the "
                       "DIVA tree; the fixture is not exercising the "
                       "promotion refusal")
    admitted, verdict = cop.admit_ranking([zero], DIVA)
    if verdict["ok"] or admitted:
        return False, ("the model promoted a zero-scored candidate: %r"
                       % (verdict,))
    if not any(r["candidate"] == zero for r in verdict["refused"]):
        return False, ("the zero-scored candidate was refused but not "
                       "NAMED: %r" % (verdict["refused"],))
    lines.append("a zero-scored candidate is refused and named")

    # ---- an unknown candidate is refused
    admitted, verdict = cop.admit_ranking(["NoSuchClass.noSuchMethod"], DIVA)
    if verdict["ok"] or admitted:
        return False, ("an unknown candidate was admitted: %r" % (verdict,))
    lines.append("a candidate the ranker does not know is refused")

    return True, "\n".join(lines)


def _a_zero_scored(cop, tree, det_order):
    """A function in the tree that the deterministic ranker scored 0."""
    rep = cop.rank_mod.rank(tree)
    for e in rep.get("entries", []):
        if e.get("score", 0) <= 0:
            return e["class"] + "." + e["method"]
    return None


# ---------------------------------------------------------------- item 4

def has_teeth():
    """The referees have teeth: each guard, disabled in a COPY, breaks.

    The mutants are planted in COPIES of the copilot's source; the live
    file is never written to.
    """
    lines = []
    cop, path = _copilot()
    if cop is None:
        return False, "%s is missing" % path

    with tempfile.TemporaryDirectory(prefix="g6copilot-yara-") as tmp:
        pos, clean = _binaries(tmp)

        # ---- MUTANT 1: the clean-control check removed
        tmp1 = tempfile.mkdtemp(prefix="g6copilot-m1-")
        try:
            dst = _tools_copy(tmp1)
            src = os.path.join(dst, "g6_triage_copilot.py")
            _mutate(src, src,
                    "    clean_hits = [r for r in fired_clean if r in set(admitted)]",
                    "    clean_hits = []")
            mut = _load(src)
            admitted, verdict = mut.admit_yara_draft(CATCH_ALL_DRAFT, [pos],
                                                     clean)
            if not verdict["ok"] or not admitted:
                return False, ("the clean-control mutant did NOT admit the "
                               "catch-all draft (verdict=%r); the mutant is "
                               "not testing the property" % (verdict,))
            lines.append("removing the clean-control check admits the "
                         "catch-all draft (the real referee refuses it)")
        finally:
            shutil.rmtree(tmp1, ignore_errors=True)

        # ---- MUTANT 2: the summary ledger's ok requirement removed
        tmp2 = tempfile.mkdtemp(prefix="g6copilot-m2-")
        try:
            dst = _tools_copy(tmp2)
            src = os.path.join(dst, "g6_triage_copilot.py")
            _mutate(src, src,
                    "    admitted = []\n"
                    "    if led[\"ok\"]:\n"
                    "        admitted = list(claims or [])",
                    "    admitted = list(claims or [])")
            mut = _load(src)
            admitted, led = mut.admit_summary(_bad_claims(), _java_tree(tmp))
            if not admitted:
                return False, ("the ledger mutant did NOT admit a refuted "
                               "summary; the mutant is not testing the "
                               "property")
            lines.append("removing the ledger's ok requirement admits a "
                         "refuted summary (the real referee refuses it)")
        finally:
            shutil.rmtree(tmp2, ignore_errors=True)

        # ---- MUTANT 3: the zero-score promotion refusal removed
        #
        # The guard has two halves: the score check refuses a
        # zero-scored candidate, and the admission line keeps only
        # candidates the deterministic order contains.  Disabling the
        # guard means disabling BOTH, or the mutant would still refuse
        # the promotion for the other reason.
        tmp3 = tempfile.mkdtemp(prefix="g6copilot-m3-")
        try:
            dst = _tools_copy(tmp3)
            src = os.path.join(dst, "g6_triage_copilot.py")
            _mutate(src, src,
                    "        elif e.get(\"score\", 0) <= 0:",
                    "        elif False:")
            _mutate(src, src,
                    "    admitted = [n for n in det_order if n in set(candidates)]",
                    "    admitted = list(candidates)")
            mut = _load(src)
            rep = mut.rank_mod.rank(DIVA)
            zero = None
            for e in rep.get("entries", []):
                if e.get("score", 0) <= 0:
                    zero = e["class"] + "." + e["method"]
                    break
            if zero is None:
                return False, ("no zero-scored candidate in the DIVA tree; "
                               "the fixture is not exercising the refusal")
            admitted, verdict = mut.admit_ranking([zero], DIVA)
            if admitted != [zero]:
                return False, ("the promotion mutant did NOT admit the "
                               "zero-scored candidate (admitted=%r); the "
                               "mutant is not testing the property"
                               % (admitted,))
            lines.append("removing the promotion refusal admits a "
                         "zero-scored candidate")
        finally:
            shutil.rmtree(tmp3, ignore_errors=True)

    return True, "\n".join(lines)


def register(item):
    item("g6.local_model.triage.copilot.summary",
         "G6 triage copilot",
         "the model's summary is admitted only when the claim ledger "
         "decides every claim: one refuted claim, a mixed ledger, or no "
         "claims at all refuses the whole summary",
         summary_referee)
    item("g6.local_model.triage.copilot.yara",
         "G6 triage copilot",
         "the model's YARA draft is admitted only when it compiles, fires "
         "on a planted positive, and does not fire on the clean control: "
         "a catch-all, a broken, an empty draft and a rule that fires on "
         "nothing are all refused",
         yara_referee)
    item("g6.local_model.triage.copilot.ranking",
         "G6 triage copilot",
         "the deterministic ranker decides the order on the real DIVA "
         "tree: the model's candidates are admitted in the deterministic "
         "order, and a zero-scored or unknown candidate is refused",
         ranking_referee)
    item("g6.local_model.triage.copilot.has.teeth",
         "G6 triage copilot",
         "each referee guard, disabled in a COPY of the copilot, breaks: "
         "removing the clean-control check admits a catch-all draft, "
         "removing the ledger's ok requirement admits a refuted summary, "
         "and removing the promotion refusal admits a zero-scored "
         "candidate",
         has_teeth)
