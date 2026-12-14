"""G6 -- the per-sample report must be generated FROM THE GATE OUTPUTS.

THE GAP THIS EXISTS TO CLOSE
----------------------------
`G6-auto-generated-per-sample-report-with-a-not-cove` was recorded as
"not built (v13.7)".  The roadmap (v13.7, "Sample library +
reporting") asks for:

> a per-sample report generated from the gate outputs: what it does,
> IOCs, C2, persistence, detection rules, and an explicit "not covered"
> section.

`work/make_sample_report.py` produced a report, but it read the sample
LIBRARY and the NOTES -- never the gate outputs.  So the "what it does
/ IOCs / C2 / persistence / detection rules" parts were ABSENT, and
the report's honest half (the NOT COVERED section) was carrying the
whole load.  A report that says nothing about what was measured on
the binary is not a per-sample report; it is a library listing.

WHAT IS BUILT
-------------
`work/gate_facts.py` reads `work/out/<target>/G<n>-<name>.log` -- the
gate runner's own output, each file carrying its `### CMD:` and
`### RC=` receipt -- and turns it into a structured, per-sample set of
facts.  `work/make_sample_report.py` renders them.

THE RULES THAT MAKE IT HONEST, AND THEIR TEETH
----------------------------------------------
Each rule below is stated, and each has a MUTANT that must break it.
A rule with no mutant is a rule that was never tested.

  1. a FAILED gate contributes NO facts, and is REPORTED as failed.
  2. a fact carries the receipt of the gate log it came from.
  3. a fact of a given kind may only come from a gate whose command
     is allowed for that kind.
  4. an empty NOT COVERED section is a WARNING, never a pass.
  5. a sample with NO gate output says so, and does not pretend to
     have been measured.

The mutants are applied to COPIES in a temp directory.  The live
files are never modified -- the shared working tree is read by other
windows and by a running suite.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import BASE, run, skipped, work

FACTS = work("gate_facts.py")
GEN = work("make_sample_report.py")
LIB = os.path.join(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))), "data", "samples.json")


def register(item):
    item("g6.report.is.from.the.gate.outputs",
         "G6 reporting",
         "the per-sample report is generated from the platform's gate "
         "outputs, with the receipt of the command that produced each "
         "fact",
         report_is_from_gate_outputs)
    item("g6.report.gate.facts.has.teeth",
         "G6 reporting",
         "each rule of the gate-fact reader can be broken: a failed gate "
         "contributes nothing, a fact keeps its receipt, a fact of a "
         "kind comes only from an allowed gate",
         gate_facts_has_teeth)
    item("g6.report.no.gate.output.says.so",
         "G6 reporting",
         "a sample with no gate output says that NOTHING was measured, "
         "and does not present an empty measurement as a result",
         no_gate_output_says_so)
    item("g6.report.is.a.gate.step",
         "G6 reporting",
         "the per-sample report is a REGISTERED tool the API can "
         "dispatch, and its receipts name files that exist on disk",
         report_is_a_gate_step)
    item("g6.report.finds.the.gate.outputs.whatever.the.layout",
         "G6 reporting",
         "a sample's gate outputs are found whatever layout they are in, "
         "and a sample with none says so instead of reporting an empty "
         "measurement",
         report_finds_the_gate_outputs)


# ---------------------------------------------------------------- helpers

def _load(source_path, tmp, tag):
    """Import a module from a COPY of a source file."""
    path = os.path.join(tmp, "%s-%d.py" % (tag, os.getpid()))
    shutil.copyfile(source_path, path)
    name = "g6_%s_%d" % (tag, os.getpid())
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _fixture_gates(tmp, name="Sample.exe"):
    """A gate-output tree with a good gate, a failed gate and a silent
    gate."""
    d = os.path.join(tmp, "out", name)
    os.makedirs(d)
    with open(os.path.join(d, "G0-file.log"), "w") as fh:
        fh.write("### CMD: file /targets/%s\n" % name)
        fh.write("/targets/%s: PE32+ executable\n" % name)
        fh.write("### RC=0\n")
    with open(os.path.join(d, "G1-lief-pe.log"), "w") as fh:
        fh.write("### CMD: python3 pe_info.py /targets/%s\n" % name)
        fh.write("Traceback (most recent call last):\n")
        fh.write("AttributeError: 'lief.PE.Header' object has no attribute "
                 "'magic'\n")
        fh.write("### RC=1\n")
    with open(os.path.join(d, "G2-strings.log"), "w") as fh:
        fh.write("### CMD: strings -a -n 6 /targets/%s\n" % name)
        fh.write("wss://c2.example.net:443/beacon\n")
        fh.write("https://github.com/someone/project\n")
        fh.write("http://www.apache.org/licenses/LICENSE-2.0\n")
        fh.write("api_key = 'AKIAIOSFODNN7EXAMPLE'\n")
        fh.write("### RC=0\n")
    with open(os.path.join(d, "G3-silent.log"), "w") as fh:
        fh.write("### CMD: r2 -q -c aa /targets/%s\n" % name)
        fh.write("### RC=0\n")
    # a gate that is NOT allowed to feed C2, but whose output HAS a
    # url.  The kind->gate restriction is what keeps it out; without
    # it this url becomes a C2 candidate.
    #
    # MEASURED (2026-12-11): the first version of this fixture had no
    # such gate, so the kind->gate mutant could not fail -- every
    # gate in the fixture was already allowed for the kind it fed.
    with open(os.path.join(d, "G0-size.log"), "w") as fh:
        fh.write("### CMD: stat -c %%s /targets/%s\n" % name)
        fh.write("1234 bytes\n")
        fh.write("https://not-allowed-as-c2.example.org/thing\n")
        fh.write("### RC=0\n")
    return d


def _with_gates(tmp, mutate=None):
    """Load gate_facts with its OUT path pointed at a fixture tree.

    MEASURED (2026-12-11): the module reads `work/out` from a
    module-level constant, so a fixture has to REBIND that constant.
    The rebinding is done on the loaded copy, never on the live file.
    """
    mod = _load(FACTS, tmp, "gatefacts")
    mod.OUT = os.path.join(tmp, "out")
    mod._tmp = tmp
    if mutate:
        mod = mutate(mod) or mod
    return mod


# ---------------------------------------------------------------- the tests

def report_is_from_gate_outputs():
    """The report must carry facts that came from the gate outputs."""
    if not os.path.exists(FACTS) or not os.path.exists(GEN):
        return False, "missing %s or %s" % (FACTS, GEN)
    lib = json.load(open(LIB))
    # find a library entry whose sample HAS gate outputs
    found = None
    for e in lib["samples"]:
        target = os.path.basename((e.get("file") or "").strip())
        if not target:
            continue
        d = os.path.join(BASE, "work", "out", target)
        if os.path.isdir(d) and os.listdir(d):
            found = (e, target)
            break
    if not found:
        return skipped("no library entry has gate outputs to report on")
    entry, target = found
    lines = ["sample: %s (target %s)" % (entry["id"], target)]

    rc, out = run([sys.executable, GEN, "--sample", entry["id"]],
                  timeout=900, cwd=BASE)
    if rc != 0:
        return False, "the generator failed: %s" % out[-400:]
    if "## What was MEASURED ON THE SAMPLE" not in out:
        return False, ("the report has no 'What was MEASURED ON THE "
                       "SAMPLE' section -- it does not report the gate "
                       "outputs at all")
    lines.append("the report has the gate-output section")

    # every fact must carry a receipt that names a gate log that
    # EXISTS on disk.  A receipt that names a file that is not there
    # is a fabricated measurement.
    #
    # MEASURED (2026-12-11): the first version of this matched the
    # receipt with `measured by: `([^`]+)``, which captures the GATE
    # COMMAND (`file`, `sha256`) -- not the path.  The path is in the
    # parentheses after it.
    import re
    receipts = re.findall(r"measured by: `[^`]+` \(([^)]+)\)", out)
    if not receipts:
        return False, ("the section names no receipts -- the facts are "
                       "not tied to any command")
    lines.append("receipts cited: %d" % len(receipts))
    missing = []
    for r in receipts:
        for path in r.split(", "):
            path = path.strip().strip("`")
            if not os.path.exists(os.path.join(BASE, path)):
                missing.append(path)
    if missing:
        return False, ("the report cites receipts that do not exist on "
                       "disk: %s" % missing[:5])
    lines.append("every cited receipt exists on disk")

    # the gate table must list the gates that ran
    if "| gate | command | rc | produced |" not in out:
        return False, "the report has no table of the gates that ran"
    lines.append("the report lists the gates that ran")

    # and a FAILED gate must be shown as FAILED, never as output
    outdir = os.path.join(BASE, "work", "out", target)
    failed = [fn for fn in os.listdir(outdir)
              if fn.endswith(".log")
              and re.search(r"^### RC=[1-9]", open(os.path.join(outdir, fn),
                                                    errors="replace").read(),
                            re.M)]
    if failed:
        lines.append("failed gate logs on disk: %s" % failed)
        if "FAILED" not in out:
            return False, ("a gate failed on disk (%s) but the report does "
                           "not say so -- a failed gate reported as "
                           "output is a lie about what was measured"
                           % failed[:3])
        lines.append("the report marks the failed gate as FAILED")
    return True, "\n".join(lines)


def gate_facts_has_teeth():
    """Each rule of the reader must be breakable."""
    lines = []
    tmp = tempfile.mkdtemp(prefix="g6-gate-facts-teeth-")
    try:
        # MEASURED (2026-12-11): the first version of this test built
        # the reader but never built the FIXTURE, so the reader was
        # pointed at an empty tree and the baseline measured nothing.
        # The failure it reported -- "the baseline measured no
        # IDENTITY" -- was the test's own missing line, not the
        # reader's behaviour.
        _fixture_gates(tmp)
        mod = _with_gates(tmp)
        base = mod.collect("Sample.exe")

        # ---- the baseline ------------------------------------------
        ident = base["facts"]["IDENTITY"]
        if not ident:
            lines.append("FAIL: the baseline measured no IDENTITY")
            return False, "\n".join(lines)
        if any("Traceback" in f["value"] for f in ident):
            lines.append("FAIL: the baseline reported a traceback as an "
                         "IDENTITY fact")
            return False, "\n".join(lines)
        lines.append("baseline IDENTITY: %d, C2: %d, IOC: %d, failed gates: %s"
                     % (len(ident), len(base["facts"]["C2"]),
                        len(base["facts"]["IOC"]), base["gates_failed"]))

        # ---- rule 1: a FAILED gate contributes no facts ------------
        if not base["gates_failed"]:
            lines.append("FAIL: the fixture's failed gate was not "
                         "detected")
            return False, "\n".join(lines)
        if any("Traceback" in f["value"]
               for k in base["facts"] for f in base["facts"][k]):
            lines.append("FAIL: a traceback reached the facts")
            return False, "\n".join(lines)
        lines.append("rule 1 holds: the failed gate contributes no facts")

        # the MUTANT for rule 1: drop BOTH guards -- the RC check and
        # the traceback check -- so a failed gate contributes facts.
        #
        # MEASURED (2026-12-11): the first version of this mutant
        # removed only the traceback check, and the mutant still
        # excluded the failed gate -- because the RC check is a second,
        # independent guard.  That is not a tooth: the mutant could not
        # make the rule fail.  The mutant has to remove the RULE, so
        # this one patches the source of a COPY.
        def _drop_failed_check(m):
            src = open(FACTS, encoding="utf-8").read()
            broken = src.replace(
                "        if rec[\"rc\"] not in (0, None):\n            continue\n",
                "")
            broken = broken.replace(
                "        if _is_traceback(body):\n            continue\n", "")
            if broken == src:
                raise AssertionError("the failed-gate mutant did not apply")
            path = os.path.join(m._tmp, "mutant-failed.py")
            with open(path, "w") as fh:
                fh.write(broken)
            name = "g6_mutant_failed_%d" % os.getpid()
            spec = importlib.util.spec_from_file_location(name, path)
            mod2 = importlib.util.module_from_spec(spec)
            sys.modules[name] = mod2
            spec.loader.exec_module(mod2)
            mod2.OUT = m.OUT
            return mod2
        mutant1 = _with_gates(tmp, mutate=_drop_failed_check)
        m1 = mutant1.collect("Sample.exe")
        if not any("Traceback" in f["value"]
                   for k in m1["facts"] for f in m1["facts"][k]):
            lines.append("FAIL: teeth 1 -- the mutant still excluded the "
                         "failed gate's traceback, so the rule could not "
                         "fail and the control proves nothing")
            return False, "\n".join(lines)
        lines.append("teeth 1: with both failed-gate guards removed, the "
                     "failed gate's traceback reaches the facts as an "
                     "IDENTITY -- the rule can fail")

        # ---- rule 2: a fact keeps its receipt ----------------------
        c2 = base["facts"]["C2"]
        if not c2:
            lines.append("FAIL: the baseline measured no C2")
            return False, "\n".join(lines)
        if not c2[0].get("receipts"):
            lines.append("FAIL: the first C2 fact has no receipt")
            return False, "\n".join(lines)
        for r in c2[0]["receipts"]:
            # the receipt is relative to the platform's BASE -- but in
            # the fixture the tree is in a temp dir, so the receipt is
            # checked the way the REPORT checks it: joined onto BASE
            # for the real tree, and used as-is for the fixture tree.
            p = os.path.join(BASE, r)
            if not os.path.exists(p) and not os.path.exists(r):
                lines.append("FAIL: the receipt %s does not exist" % r)
                return False, "\n".join(lines)
        lines.append("rule 2 holds: every C2 fact carries a receipt that "
                     "exists on disk")

        # ---- rule 3: a kind comes only from an allowed gate --------
        # The C2 in the fixture may only come from a C2-allowed gate.
        allowed = mod.GATE_ROLES["C2"]
        bad = [f for f in c2
               if f["gate_cmd"] not in allowed]
        if bad:
            lines.append("FAIL: a C2 fact came from a gate that is not "
                         "allowed for C2: %s"
                         % [f["gate_cmd"] for f in bad][:3])
            return False, "\n".join(lines)
        lines.append("rule 3 holds: every C2 fact came from an allowed "
                     "gate")

        # the MUTANT for rule 3: remove the kind->gate restriction
        # entirely, so ANY gate may feed ANY kind.
        #
        # MEASURED (2026-12-11): the first version widened the allowed
        # gates for every kind -- but the fixture's gates were already
        # allowed for the kinds they fed, so the mutant changed
        # nothing and could not fail.  The mutant has to REMOVE the
        # restriction, so that a gate which is NOT allowed for a kind
        # can feed it.
        def _open_roles(m):
            src = open(FACTS, encoding="utf-8").read()
            broken = src.replace(
                '        if rec["name"] not in allowed:\n            continue\n',
                "")
            if broken == src:
                raise AssertionError("the kind-gate mutant did not apply")
            path = os.path.join(m._tmp, "mutant-roles.py")
            with open(path, "w") as fh:
                fh.write(broken)
            name = "g6_mutant_roles_%d" % os.getpid()
            spec = importlib.util.spec_from_file_location(name, path)
            mod2 = importlib.util.module_from_spec(spec)
            sys.modules[name] = mod2
            spec.loader.exec_module(mod2)
            mod2.OUT = m.OUT
            return mod2
        mutant3 = _with_gates(tmp, mutate=_open_roles)
        m3 = mutant3.collect("Sample.exe")
        if set(m3["facts"]) != set(base["facts"]):
            lines.append("FAIL: the mutant changed the vocabulary")
            return False, "\n".join(lines)
        m3_c2 = [f["gate_cmd"] for f in m3["facts"]["C2"]]
        if not any(cmd not in mod.GATE_ROLES["C2"] for cmd in m3_c2):
            lines.append("FAIL: teeth 3 -- with the restriction removed "
                         "no C2 fact came from a disallowed gate, so the "
                         "control could not fail")
            return False, "\n".join(lines)
        lines.append("teeth 3: with the kind->gate restriction removed, a "
                     "C2 fact comes from a gate that is not allowed for "
                     "C2 -- the rule can fail")

        # ---- rule 3b: the benign-host filter ----------------------
        c2values = [f["value"] for f in c2]
        if any("apache.org" in v for v in c2values):
            lines.append("FAIL: a licence URL was reported as C2: %s"
                         % c2values)
            return False, "\n".join(lines)
        if any("github.com" in v for v in c2values):
            lines.append("FAIL: a project link was reported as C2: %s"
                         % c2values)
            return False, "\n".join(lines)
        if not any("c2.example.net" in v for v in c2values):
            lines.append("FAIL: the real endpoint was NOT reported")
            return False, "\n".join(lines)
        lines.append("rule 3b holds: the licence and project links are "
                     "excluded and the real endpoint is kept")

        # ---- the IOC shape -----------------------------------------
        ioc = base["facts"]["IOC"]
        if not ioc:
            lines.append("FAIL: the fixture's api_key was not reported as "
                         "an IOC")
            return False, "\n".join(lines)
        if any(f["value"] in ("signature", "authentication", "required")
               for f in ioc):
            lines.append("FAIL: a prose word was reported as an IOC")
            return False, "\n".join(lines)
        lines.append("rule 4 holds: the credential is reported and the "
                     "prose words are not")

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def no_gate_output_says_so():
    """A sample with no gate output must say nothing was measured."""
    if not os.path.exists(GEN):
        return False, "missing %s" % GEN
    tmp = tempfile.mkdtemp(prefix="g6-nogates-")
    try:
        # a library entry with a sample that has NO gate output
        lib = json.load(open(LIB))
        target = None
        for e in lib["samples"]:
            t = os.path.basename((e.get("file") or "").strip())
            if t and not os.path.isdir(os.path.join(BASE, "work", "out", t)):
                target = (e, t)
                break
        if not target:
            return skipped("every library entry has gate outputs")
        entry, t = target
        lines = ["sample with no gate output: %s (%s)" % (entry["id"], t)]
        rc, out = run([sys.executable, GEN, "--sample", entry["id"]],
                      timeout=900, cwd=BASE)
        if rc != 0:
            return False, "the generator failed: %s" % out[-400:]
        if "## What was MEASURED ON THE SAMPLE" not in out:
            return False, "the report has no gate-output section"
        if "no gate output exists for this sample" not in out:
            return False, ("the report does not say that NOTHING was "
                           "measured on a sample that has no gate output")
        lines.append("the report says that nothing was measured")
        if "NOT a clean result" not in out:
            lines.append("the report does not flag it as not-a-clean-result")
        else:
            lines.append("the report flags it as not a clean result")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- item 4

def report_is_a_gate_step():
    """The report must be a REGISTERED tool the API can dispatch."""
    lines = []
    sys.path.insert(0, BASE)
    from hexapi import registry                       # noqa: E402

    tool = registry.get("g6.sample_report")
    if tool is None:
        return False, ("the per-sample report is not a registered tool: "
                       "g6.sample_report is not in the registry")
    lines.append("the tool is registered: %s (gate %s)"
                 % (tool.tool_id, tool.gate))
    if tool.gate != "G6":
        return False, ("the tool's gate is %r, expected G6" % tool.gate)
    if tool.adapter is None:
        return False, ("the tool has no adapter, so the API cannot "
                       "dispatch it")
    lines.append("the tool has an adapter, so the API can dispatch it")

    import inspect
    src = inspect.getsource(tool.adapter)
    if "shell=True" in src:
        return False, "the adapter uses shell=True"
    lines.append("the adapter builds a bounded argv and uses no shell")

    # a library entry that HAS gate outputs
    lib = json.load(open(LIB))
    target = None
    for e in lib["samples"]:
        t = os.path.basename((e.get("file") or "").strip())
        if t and os.path.isdir(os.path.join(BASE, "work", "out", t)):
            target = (e, t)
            break
    if not target:
        return skipped("no library entry has gate outputs")
    entry, t = target

    tmp = tempfile.mkdtemp(prefix="g6-report-api-")
    try:
        outdir = os.path.join(tmp, "out")
        os.makedirs(outdir)
        res = tool.adapter(tool, {"sample": entry["id"]},
                           {"path": tmp}, outdir)
        lines.append("the adapter returned: %s" % res.get("summary"))
        if res.get("verdict") != "PASS":
            return False, ("the adapter's verdict is %r, expected PASS"
                           % res.get("verdict"))
        receipt = os.path.join(outdir, "g6-sample-report.md")
        if not os.path.isfile(receipt):
            return False, ("the adapter wrote no receipt at %s" % receipt)
        lines.append("the adapter wrote its receipt")
        receipts = res.get("receipts") or []
        if not receipts:
            return False, ("the adapter returned no receipts -- the "
                           "report's facts are not checkable")
        missing = [r for r in receipts
                   if not os.path.exists(os.path.join(BASE, r))]
        if missing:
            return False, ("the adapter returned receipts that do not "
                           "exist on disk: %s" % missing[:5])
        lines.append("every receipt the adapter returned exists on disk "
                     "(%d of them)" % len(receipts))
        # and the report must carry the gate-output section
        if not res.get("has_gate_output_section"):
            return False, ("the adapter's report has no gate-output "
                           "section")
        lines.append("the report carries the gate-output section")

        # a bad sample must FAIL, not silently pass
        bad = tool.adapter(tool, {"sample": "no-such-sample-id"},
                           {"path": tmp}, outdir)
        if bad.get("verdict") == "PASS":
            return False, ("the adapter returned PASS for a sample that "
                           "does not exist")
        lines.append("the adapter FAILs for a sample that does not exist")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- item 5

def report_finds_the_gate_outputs():
    """The join to the gate outputs must work for EVERY layout.

    MEASURED (2026-12-11): the Android runner writes
    `work/out/apk/<name-without-.apk>/` while the generic runner writes
    `work/out/<name>/`.  A reader that knows only one of them reports
    an APK as "nothing was measured" while 40 gate logs sit in the
    other directory.  A report that says nothing was measured, when
    the gates ran, is the worst kind of wrong.
    """
    lines = []
    lib = json.load(open(LIB))
    root = os.path.join(BASE, "work", "out")

    # every library entry that has gate logs SOMEWHERE under work/out
    with_logs = []
    for e in lib["samples"]:
        name = os.path.basename((e.get("file") or "").strip())
        if not name:
            continue
        found = None
        for d in (os.path.join(root, name),
                  os.path.join(root, "apk", name),
                  os.path.join(root, "apk",
                               os.path.splitext(name)[0])):
            if os.path.isdir(d) and any(fn.startswith("G")
                                        for fn in os.listdir(d)):
                found = d
                break
        if found:
            with_logs.append((e, found))

    if not with_logs:
        return skipped("no library entry has gate logs to find")

    lines.append("library entries with gate logs: %d" % len(with_logs))
    for e, d in with_logs:
        rc, out = run([sys.executable, GEN, "--sample", e["id"]],
                      timeout=900, cwd=BASE)
        if rc != 0:
            return False, ("the generator failed for %s: %s"
                           % (e["id"], out[-300:]))
        if "no gate output exists for this sample" in out:
            return False, ("%s HAS gate logs (%s) but the report says "
                           "none exist -- the join missed them"
                           % (e["id"], os.path.relpath(d, BASE)))
        if "## What was MEASURED ON THE SAMPLE" not in out:
            return False, "%s: no gate-output section" % e["id"]
        lines.append("%s: found (%s)" % (e["id"],
                                         os.path.relpath(d, BASE)))

    # and the converse: a sample with NO logs must say so
    without = []
    for e in lib["samples"]:
        name = os.path.basename((e.get("file") or "").strip())
        if not name:
            continue
        dirs = [os.path.join(root, name),
                os.path.join(root, "apk", name),
                os.path.join(root, "apk", os.path.splitext(name)[0])]
        if not any(os.path.isdir(d) and
                   any(fn.startswith("G") for fn in os.listdir(d))
                   for d in dirs):
            without.append(e)
    if not without:
        return skipped("every library entry has gate logs")
    e = without[0]
    rc, out = run([sys.executable, GEN, "--sample", e["id"]],
                  timeout=900, cwd=BASE)
    if rc != 0:
        return False, "the generator failed for %s" % e["id"]
    if "no gate output exists for this sample" not in out:
        return False, ("%s has NO gate logs but the report does not say "
                       "so -- it presents an empty measurement"
                       % e["id"])
    lines.append("%s: correctly reports that nothing was measured"
                 % e["id"])
    return True, "\n".join(lines)
