"""v13.8 -- the ledger / registry / suite CONSISTENCY audit must have teeth.

WHAT THIS CASE IS FOR
---------------------
The platform's rule is that a gap is CLOSED only when it names a
registered regression test that PASSES.  The tracker enforces that AT
THE MOMENT OF CLOSURE.  Nothing checked that the ledger still agrees
with the suite weeks later: the evidence test could be renamed or
deleted, or could start FAILING, and the ledger would still say
CLOSED.

`tools/w14_consolidation_audit.py` is the instrument that checks this.
An audit that reports "CLEAN" for a broken ledger is worse than no
audit, because a CLEAN report is a CLAIM that the ledger is sound.  So
the audit itself must be shown able to FAIL.

The teeth
---------
The audit is mutated in a COPY (never in the shared tree) and each
mutation must make the audit REPORT drift that the unmutated audit
does not report:

  1. the evidence-test EXISTENCE check removed -> a gap closed on a
     test that does not exist goes unreported;
  2. the evidence-test VERDICT check removed -> a gap closed on a
     FAILING test goes unreported;
  3. the OPEN-carries-a-closed_by check removed -> an inconsistent
     row goes unreported;
  4. the registry's adapter-script check removed -> a tool whose
     adapter names a missing script goes unreported.

Each tooth also asserts the UNMUTATED audit catches the bad case, so
a tooth cannot pass by being inert in both directions.

WHY A COPIED LEDGER, NOT THE REAL ONE
--------------------------------------
The audit takes the ledger path as an argument precisely so that it
can be pointed at a CRAFTED ledger.  The real ledger is never touched,
and the audit never writes to the ledger -- closing a gap goes
through the tracker, and a second, quieter way to change a verdict is
exactly the thing this platform does not want.
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from _common import BASE, work                      # noqa: E402

TOOL = os.path.join(BASE, "tools", "w14_consolidation_audit.py")


def _load(tag, path):
    """Import a copy of the audit under a unique module name."""
    spec = importlib.util.spec_from_file_location("w14_audit_%s" % tag,
                                                  path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["w14_audit_%s" % tag] = mod
    spec.loader.exec_module(mod)
    return mod


def _crafted(tmp, rows):
    """A crafted ledger, as a file."""
    path = os.path.join(tmp, "crafted.jsonl")
    with open(path, "w") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
    return path


def _gap(gid, closed_by, status="CLOSED"):
    return {"id": gid, "gate": "G4", "missing": "a crafted gap",
            "blocked_by": "", "sample": "x", "samples": ["x"],
            "count": 1, "closed_by": closed_by, "status": status}


def _verdicts(**kw):
    out = {"crafted.evidence.passes": "PASS",
           "crafted.evidence.fails": "FAIL"}
    out.update(kw)
    return out


def audit_has_teeth():
    """Every guard must be shown able to FAIL."""
    if not os.path.isfile(TOOL):
        return False, "tools/w14_consolidation_audit.py is missing"
    lines = []
    tmp = tempfile.mkdtemp(prefix="w14-audit-teeth-")
    try:
        src = open(TOOL).read()

        def variant(tag, old, new, count=1):
            if old not in src:
                return None, ("%s: the mutation target %r is not in the "
                              "tool" % (tag, old[:70]))
            path = os.path.join(tmp, "audit_%s.py" % tag)
            with open(path, "w") as fh:
                fh.write(src.replace(old, new, count))
            return _load(tag, path), None

        ref = _load("ref", TOOL)

        # ---- the crafted ledger the teeth are measured against -----
        #  * c-missing  : CLOSED on a test that is NOT registered
        #  * c-failing  : CLOSED on a test whose verdict is FAIL
        #  * c-open     : OPEN but carrying a closed_by
        rows = [_gap("c-missing", "crafted.no.such.test"),
                _gap("c-failing", "crafted.evidence.fails"),
                _gap("c-open", "crafted.evidence.passes", status="OPEN")]
        path = _crafted(tmp, rows)
        names = {"crafted.evidence.passes": "crafted.py",
                 "crafted.evidence.fails": "crafted.py"}
        verdicts = _verdicts()
        base = ref.audit_ledger(rows, names, verdicts)[0]
        base_ids = {d["id"] for d in base}
        for want in ("c-missing", "c-failing", "c-open"):
            if want not in base_ids:
                return False, ("the control: the unmutated audit did NOT "
                               "report %r -- the tooth would be measuring "
                               "nothing" % want)
        lines.append("the control: the unmutated audit reports all three "
                     "crafted defects")

        # TEETH 1: the EXISTENCE check removed.
        mod, err = variant("no_existence",
                           '            elif closed_by:\n'
                           '                drift.append({"id": gid,\n'
                           '                              "problem": "CLOSED on %r, which is NOT a "\n'
                           '                                         "registered test" % closed_by})',
                           '            elif closed_by:\n'
                           '                pass')
        if mod is None:
            return False, err
        drift, _shared = mod.audit_ledger(rows, names, verdicts)
        ids = {d["id"] for d in drift}
        if "c-missing" in ids:
            return False, ("teeth 1: with the existence check removed the "
                           "missing test was STILL reported -- the "
                           "mutation does not bite")
        if len(drift) >= len(base):
            return False, ("teeth 1: with the existence check removed the "
                           "drift count did not FALL (%d -> %d) -- the "
                           "mutation does not bite"
                           % (len(base), len(drift)))
        lines.append("teeth 1: a gap closed on a test that does not exist "
                     "is reported, and the tool without the check does "
                     "not report it")

        # TEETH 2: the VERDICT check removed.
        mod, err = variant("no_verdict",
                           '                if verdicts is not None:',
                           '                if False:')
        if mod is None:
            return False, err
        drift, _shared = mod.audit_ledger(rows, names, verdicts)
        ids = {d["id"] for d in drift}
        if "c-failing" in ids:
            return False, ("teeth 2: with the verdict check removed the "
                           "FAILING evidence test was STILL reported -- "
                           "the mutation does not bite")
        if len(drift) >= len(base):
            return False, ("teeth 2: with the verdict check removed the "
                           "drift count did not FALL (%d -> %d) -- the "
                           "mutation does not bite"
                           % (len(base), len(drift)))
        lines.append("teeth 2: a gap closed on a FAILING evidence test is "
                     "reported, and the tool without the check does not "
                     "report it")

        # TEETH 3: the OPEN-carries-a-closed_by check removed.
        mod, err = variant("no_open_check",
                           '        if status == "OPEN" and closed_by:',
                           '        if False:')
        if mod is None:
            return False, err
        drift, _shared = mod.audit_ledger(rows, names, verdicts)
        ids = {d["id"] for d in drift}
        if "c-open" in ids:
            return False, ("teeth 3: with the OPEN check removed the "
                           "inconsistent row was STILL reported -- the "
                           "mutation does not bite")
        if len(drift) >= len(base):
            return False, ("teeth 3: with the OPEN check removed the "
                           "drift count did not FALL (%d -> %d) -- the "
                           "mutation does not bite"
                           % (len(base), len(drift)))
        lines.append("teeth 3: an OPEN gap carrying a closed_by is "
                     "reported, and the tool without the check does not "
                     "report it")

        # TEETH 4: the registry's adapter-script check removed.
        #
        # The check reads the registry's OWN module, so the tooth is
        # measured by pointing the audit at a CRAFTED registry whose
        # adapter names a script that does not exist.  The mutation
        # removes the check from the audit; the registry is left alone.
        mod, err = variant("no_script_check",
                           """        for m in re.finditer(r'(?<![\\w])_py\\(\\s*["\\']([^"\\']+)["\\']', src):""",
                           "        for m in []:")
        if mod is None:
            return False, err
        fake_registry = os.path.join(tmp, "fake_registry.py")
        with open(fake_registry, "w") as fh:
            fh.write(
                "import os\n"
                "BASE = %r\n"
                "class Tool(object):\n"
                "    def __init__(self, tool_id, gate, title, description,\n"
                "                 target_kinds, params, timeout, adapter):\n"
                "        self.tool_id = tool_id\n"
                "        self.gate = gate\n"
                "        self.title = title\n"
                "        self.description = description\n"
                "        self.adapter = adapter\n"
                "def _py(name):\n"
                "    return os.path.join(BASE, 'tools', name)\n"
                "def _work_py(name):\n"
                "    return os.path.join(BASE, 'work', name)\n"
                "def adapter_missing(tool, params, target, outdir):\n"
                "    argv = ['python3', _py('no_such_script.py')]\n"
                "    return {}\n"
                "def all_tools():\n"
                "    return [Tool('g6.crafted', 'G6', 't', 'd', ('directory',),\n"
                "                 {}, 60, adapter_missing)]\n" % BASE)
        import importlib.util as iu
        spec = iu.spec_from_file_location("fake_registry_mod", fake_registry)
        fake = iu.module_from_spec(spec)
        sys.modules["fake_registry_mod"] = fake
        spec.loader.exec_module(fake)

        got_ref = ref.registry_report(fake)
        got_mod = mod.registry_report(fake)
        if not got_ref["problems"]:
            return False, ("teeth 4 control: the unmutated audit did NOT "
                           "report the crafted registry's missing script "
                           "-- the tooth would be measuring nothing")
        if got_mod["problems"]:
            return False, ("teeth 4: with the script check removed the "
                           "missing script was STILL reported -- the "
                           "mutation does not bite")
        lines.append("teeth 4: a tool whose adapter names a missing "
                     "script is reported, and the tool without the check "
                     "does not report it")

        # The crafted ledger file must be READABLE by the audit's own
        # loader, and the audit must refuse a ledger that does not
        # parse -- a broken ledger is not an empty one.
        broken = os.path.join(tmp, "broken.jsonl")
        with open(broken, "w") as fh:
            fh.write("{not json\n")
        try:
            ref.load_ledger(broken)
        except ref.AuditError:
            lines.append("the audit refuses a ledger that does not parse")
        else:
            return False, ("the audit ACCEPTED a ledger that does not "
                           "parse -- a broken ledger would be read as an "
                           "empty one")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return True, "; ".join(lines)


def register(item):
    item("v14.consolidation.audit.has.teeth", "v13.8 self-improvement",
         "the ledger/registry/suite consistency audit must be shown able "
         "to FAIL: with the evidence-test existence check, the evidence "
         "verdict check, the OPEN-row check or the registry script check "
         "removed, each stops reporting its defect, while the unmutated "
         "audit catches all four and refuses a ledger that does not "
         "parse",
         audit_has_teeth)
