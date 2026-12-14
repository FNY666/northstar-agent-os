"""G4 -- the BEHAVIOUR LAYER: channels -> signals -> verdict.

THE PROBLEM THIS CASE EXISTS FOR
---------------------------------
The G4 harness captures five channels (API calls, file, registry, network,
process tree).  Those are raw facts.  The dig report
(`work/reports/commercial-platform-dig-2026-12-10.md`) names two gaps
that sit ON TOP of the channels:

  * `G4-six-layer-behavior-report-template`  -- the report template
  * `G4-verdict-confidence-rerun-advice`     -- the verdict, its
    confidence, and what to change next run

The dig report's own wording carries the requirement that matters most:

    置信度与重跑建议（零行为时 verdict 只能是"未定"）
    -- confidence and rerun advice (when there is ZERO BEHAVIOUR the
    verdict can only be "undetermined")

So the rule this file enforces is:

    A ZERO-BEHAVIOUR SAMPLE IS UNDETERMINED, NEVER CLEAN.

and the supporting rule that makes that honest:

    A CHANNEL THAT COULD NOT BE POPULATED IS BLINDNESS, NOT BEHAVIOUR.

A report that says "no suspicious behaviour" when the instrument could not
see anything is claiming a negative it did not establish -- the same
fault the G4 limits section already guards against for the network
channel.

WHAT IS ASSERTED, AND WHY EACH ASSERTION IS A FINDING
-----------------------------------------------------
1. THE DERIVATIONS PRODUCE THE SIGNALS THEY CLAIM.  Every signal names
   the RULE it was derived by and carries the EVIDENCE, so a reader can
   check the derivation without re-running anything.  A signal with no
   rule, no evidence or no stated confidence is a finding nobody can
   check, and `validate_rules()` says so.

2. A MALICIOUS-LOOKING SAMPLE IS MALICIOUS.  The self-authored
   `behaviour` sample performs four strong behaviours (an anti-analysis
   call, a startup-path write, a credentials-path read, and a write
   attempted outside the sandbox's scratch space).  The verdict must be
   MALICIOUS, and it must be MALICIOUS *because those four signals were
   observed* -- not because the harness knows the sample's name.

3. A BENIGN-LOOKING SAMPLE IS NOT "CLEAN".  The beacon does ordinary
   things (write a file, rename it, chmod it, fork a shell).  Its
   verdict must be BENIGN or SUSPICIOUS, and the report must say that
   the instrument sees syscalls and paths, not intent.  There is no
   verdict that says "clean".

4. A ZERO-BEHAVIOUR SAMPLE IS UNDETERMINED.  A sample that does
   nothing observable must produce UNDETERMINED with a stated reason --
   and the reason must be distinguishable from "the instrument was
   blind".  This is the gap's exact wording.

5. THE ABSENT SIGNALS SAY WHY THEY ARE ABSENT.  Every signal that was
   NOT derived must carry a reason, and the reason must distinguish
   "the channel was populated and the behaviour was not in it" from
   "the channel could not be populated, so we cannot say".  The
   registry signal on Linux is the canonical example of the second kind:
   Linux HAS no registry, so the signal is not observable there, not
   absent.

6. THE TEETH.  Each derivation is reverted in a copy and the matching
   check is required to FAIL.  A revert that removes the CAPABILITY, not
   one of its sites (roadmap section 1.2a, fault 41).

7. THE PARSER'S BLIND SPOT IS GONE.  MEASURED 2026-12-10: `openat`'s
   path is its SECOND argument, but the parser read the FIRST -- which
   is the dirfd.  `_unquote("AT_FDCWD</sample>")` returns None, so the
   early return dropped EVERY openat event, and openat is the syscall
   modern Linux uses for almost every file open.  The file channel could
   not see the sample's opens at all.  The item asserts that an openat
   with a path IS now parsed, and that an openat with O_WRONLY is
   classified as a WRITE rather than a read.
"""
import json
import os
import subprocess
import sys

TESTS = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(TESTS))
TOOLS = os.path.join(BASE, "tools", "g4")
sys.path.insert(0, TOOLS)

BEHAVIOUR_SRC = os.path.join(BASE, "work", "g4_samples", "behaviour.c")
BEHAVIOUR = os.path.join(BASE, "work", "g4_samples", "behaviour")
BEACON_SRC = os.path.join(BASE, "work", "g4_samples", "beacon.c")
BEACON = os.path.join(BASE, "work", "g4_samples", "beacon")

#: A sample that does NOTHING.  It exists so the zero-behaviour path is
#: exercised against a real capture instead of a hand-written dict: a
#: zero-behaviour verdict proved only on a synthetic dict is a claim, not
#: a measurement.  `int main(void) { return 0; }` is still a real
#: process, so the channels are populated with the loader's own activity
#: and the behaviour layer has to decide, from THAT, that the sample did
#: nothing observable.
IDLE_SRC = "int main(void) { return 0; }\n"


def register(item):
    item("g4.behaviour.derivations.are.checkable", "G4 dynamic analysis",
         "every behaviour signal names the rule it was derived by and "
         "carries its evidence",
         regression_derivation_checkable)
    item("g4.behaviour.strong.signals.produce.malicious", "G4 dynamic analysis",
         "a sample performing the strong behaviours is judged MALICIOUS, "
         "and the verdict names the signals it rests on",
         regression_malicious)
    item("g4.behaviour.benign.is.not.clean", "G4 dynamic analysis",
         "a benign sample is never judged 'clean': the verdict says what "
         "the instrument saw and how far that goes",
         regression_benign_not_clean)
    item("g4.behaviour.zero.is.undetermined", "G4 dynamic analysis",
         "a zero-behaviour sample is UNDETERMINED, never CLEAN, and the "
         "report says what to change next run",
         regression_zero_undetermined)
    item("g4.behaviour.absent.signals.say.why", "G4 dynamic analysis",
         "every signal that was not observed carries a reason that "
         "distinguishes blindness from absence",
         regression_absent_why)
    item("g4.behaviour.parser.sees.opens", "G4 dynamic analysis",
         "the file parser sees openat() with a path, and knows an O_WRONLY "
         "open is a write",
         regression_parser_openat)
    item("g4.behaviour.derivations.have.teeth", "G4 dynamic analysis",
         "each derivation fails when its capability is removed",
         regression_teeth)
    item("g4.behaviour.six.layers.are.present", "G4 dynamic analysis",
         "the six-layer report carries a verdict, an ATT&CK mapping that "
         "cites its signals, an indicator list, a process tree, normalised "
         "network flows and hashed attachments",
         regression_six_layers)
    item("g4.behaviour.split.syscalls.keep.their.outcome", "G4 dynamic analysis",
         "a syscall strace split across two lines keeps its return value "
         "and its errno",
         regression_split_syscall)
    item("g4.behaviour.every.rule.can.fire", "G4 dynamic analysis",
         "every signal rule in the table can actually be produced by a "
         "report, and a rule that cannot fire is reported as dead rather "
         "than as an absent behaviour",
         regression_every_rule_can_fire)


# ------------------------------------------------------------------ helpers


def _detail(*lines):
    return "\n".join(lines)


def _build(src_path, out_path, source=None):
    """Compile a C source into a sample binary.  Returns the path or None."""
    if source is not None:
        os.makedirs(os.path.dirname(src_path), exist_ok=True)
        with open(src_path, "w") as fh:
            fh.write(source)
    if os.path.exists(out_path) and \
            os.path.getmtime(out_path) >= os.path.getmtime(src_path):
        return out_path
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    r = subprocess.run(["gcc", "-O0", "-g", "-o", out_path, src_path],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        return None
    return out_path


def _ensure_behaviour():
    if not os.path.exists(BEHAVIOUR_SRC):
        return None
    return _build(BEHAVIOUR_SRC, BEHAVIOUR)


def _ensure_beacon():
    if not os.path.exists(BEACON_SRC):
        return None
    return _build(BEACON_SRC, BEACON)


def _ensure_idle(tmp):
    src = os.path.join(tmp, "idle.c")
    out = os.path.join(tmp, "idle")
    return _build(src, out, source=IDLE_SRC)


def _run(sample, name, tmp, timeout=120):
    """Run one sample through the whole G4 path.  Returns (report, run)."""
    import g4_run
    run = g4_run.run_sample(sample, [],
                            workdir=os.path.join(tmp, "run_" + name),
                            timeout=timeout)
    import g4_report
    return g4_report.build_report(run), run


# ------------------------------------------------------------------ items


def regression_derivation_checkable():
    """Every signal must name its rule and carry its evidence."""
    import tempfile
    tmp = tempfile.mkdtemp(prefix="g4-beh-check-")
    try:
        exe = _ensure_behaviour()
        if exe is None:
            return False, "the behaviour sample could not be built"
        rep, _ = _run(exe, "behaviour", tmp)
        beh = rep.get("behaviour") or {}
        sigs = beh.get("signals") or []
        if not sigs:
            return False, "no behaviour signals were derived at all"
        problems = beh.get("rule_problems") or []
        if problems:
            return False, _detail("these signals are not checkable:", *problems)
        import behaviour as behaviour_mod
        for s in sigs:
            if s["name"] not in behaviour_mod.SIGNAL_RULES:
                return False, ("signal %r names no rule, so nobody can "
                               "look it up" % s["name"])
            if not s.get("evidence"):
                return False, ("signal %r carries no evidence" % s["name"])
            if s.get("confidence") not in ("HIGH", "MEDIUM", "LOW"):
                return False, ("signal %r has confidence %r"
                               % (s["name"], s.get("confidence")))
            if not s.get("confidence_reason"):
                return False, ("signal %r does not say WHY it has that "
                               "confidence" % s["name"])
        print("%d signals, each with a rule, evidence and a stated "
              "confidence" % len(sigs))
        for s in sigs:
            print("  [%s] %-32s %s" % (s["confidence"], s["name"],
                                       s["title"]))
        return True, ("all %d signals name the rule they were derived by "
                      "and carry their evidence" % len(sigs))
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


def regression_malicious():
    """A sample doing the strong things must be judged MALICIOUS."""
    import tempfile
    tmp = tempfile.mkdtemp(prefix="g4-beh-mal-")
    try:
        exe = _ensure_behaviour()
        if exe is None:
            return False, "the behaviour sample could not be built"
        rep, _ = _run(exe, "behaviour", tmp)
        sv = rep.get("sample_verdict") or {}
        got = sv.get("verdict")
        basis = sv.get("basis") or {}
        strong = set(basis.get("strong") or [])
        expected = {"defense.evasion", "persistence.startup",
                    "collection.read.sensitive", "persistence.location"}
        missing = expected - strong
        if missing:
            return False, _detail(
                "these strong signals were NOT observed on a sample that "
                "performs them:", *sorted(missing))
        if got != "MALICIOUS":
            return False, ("the verdict is %r, expected MALICIOUS (strong "
                           "signals observed: %s)"
                           % (got, ", ".join(sorted(strong))))
        if not sv.get("confidence"):
            return False, "the verdict carries no confidence"
        if not sv.get("confidence_reason"):
            return False, ("the verdict carries a confidence but does not "
                           "say why")
        print("verdict: %s (%s)" % (got, sv.get("confidence")))
        print("reason : %s" % sv.get("reason"))
        print("strong : %s" % ", ".join(sorted(strong)))
        return True, ("the verdict is MALICIOUS, it rests on %d strong "
                      "signals that were each observed directly, and it "
                      "states its confidence" % len(strong))
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


def regression_benign_not_clean():
    """A benign sample must never be judged 'clean'."""
    import tempfile
    tmp = tempfile.mkdtemp(prefix="g4-beh-ben-")
    try:
        exe = _ensure_beacon()
        if exe is None:
            return False, "the beacon sample could not be built"
        rep, _ = _run(exe, "beacon", tmp)
        sv = rep.get("sample_verdict") or {}
        got = sv.get("verdict")
        if got in ("CLEAN", "SAFE", "NONE"):
            return False, ("the verdict is %r, but no verdict may claim "
                           "the sample is clean: the instrument sees "
                           "syscalls and paths, not intent" % got)
        if got not in ("BENIGN", "SUSPICIOUS", "MALICIOUS", "UNDETERMINED"):
            return False, "the verdict %r is not one of the four" % got
        conf_reason = sv.get("confidence_reason") or ""
        if "intent" not in conf_reason and "not CLEAN" not in \
                (sv.get("rerun_advice") and " ".join(sv["rerun_advice"]) or ""):
            return False, ("neither the confidence reason nor the rerun "
                           "advice says that the instrument sees behaviour, "
                           "not intent: %r" % conf_reason)
        advice = sv.get("rerun_advice") or []
        if not advice:
            return False, "the verdict carries no rerun advice"
        print("verdict: %s (%s)" % (got, sv.get("confidence")))
        print("why    : %s" % conf_reason)
        for a in advice:
            print("  next  : %s" % a)
        return True, ("the verdict is %r, it never claims the sample is "
                      "clean, and it carries %d pieces of rerun advice"
                      % (got, len(advice)))
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


def regression_zero_undetermined():
    """A zero-behaviour sample is UNDETERMINED, never CLEAN."""
    import tempfile
    tmp = tempfile.mkdtemp(prefix="g4-beh-zero-")
    try:
        exe = _ensure_idle(tmp)
        if exe is None:
            return False, "the idle sample could not be built"
        rep, _ = _run(exe, "idle", tmp)
        sv = rep.get("sample_verdict") or {}
        got = sv.get("verdict")
        if got == "CLEAN":
            return False, ("the verdict is CLEAN for a sample that did "
                           "nothing -- the gap's rule is that zero "
                           "behaviour is UNDETERMINED, never CLEAN")
        if got != "UNDETERMINED":
            print("verdict: %s" % got)
            print("signals: %s" % ", ".join(
                s["name"] for s in (rep.get("behaviour") or {}).get("signals")
                or []))
            return False, ("the verdict for a zero-behaviour sample is %r, "
                           "expected UNDETERMINED" % got)
        reason = sv.get("reason") or ""
        if not reason:
            return False, "the UNDETERMINED verdict carries no reason"
        kind = sv.get("observed_kind")
        if kind not in ("ZERO BEHAVIOUR", "CHANNEL BLIND",
                        "INSTRUMENT FAILED"):
            return False, ("the UNDETERMINED verdict does not say WHY it "
                           "is undetermined (observed_kind=%r)" % kind)
        advice = sv.get("rerun_advice") or []
        if not advice:
            return False, ("the UNDETERMINED verdict carries no rerun "
                           "advice: the gap says 'report what to change "
                           "next run'")
        print("verdict : %s" % got)
        print("kind    : %s" % kind)
        print("reason  : %s" % reason)
        for a in advice:
            print("  next   : %s" % a)
        return True, ("a zero-behaviour sample is UNDETERMINED (kind: %s), "
                      "not CLEAN, and it carries %d pieces of rerun advice"
                      % (kind, len(advice)))
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


def regression_absent_why():
    """Every absent signal must say why, and distinguish blindness."""
    import tempfile
    tmp = tempfile.mkdtemp(prefix="g4-beh-abs-")
    try:
        exe = _ensure_behaviour()
        if exe is None:
            return False, "the behaviour sample could not be built"
        rep, _ = _run(exe, "behaviour", tmp)
        beh = rep.get("behaviour") or {}
        absent = beh.get("absent") or []
        if not absent:
            return False, "no absent signals were reported at all"
        import behaviour as behaviour_mod
        expected = set(behaviour_mod.SIGNAL_RULES) - \
            {s["name"] for s in beh.get("signals") or []}
        if {a["name"] for a in absent} != expected:
            return False, ("the absent signals do not cover the "
                           "un-derived rules: missing %s"
                           % sorted(expected - {a["name"] for a in absent}))
        for a in absent:
            if not a.get("reason"):
                return False, ("the absent signal %r carries no reason"
                               % a["name"])
            if a.get("kind") not in ("not-observed", "channel-blind"):
                return False, ("the absent signal %r has kind %r, which "
                               "distinguishes nothing" % (a["name"],
                                                         a.get("kind")))
        # The registry signal on Linux must be channel-blind, NOT
        # not-observed: Linux has no registry, so the signal is not
        # observable there.  Calling it "not observed" would report a
        # platform fact as a behaviour fact.
        reg = [a for a in absent if a["name"] == "registry.write"]
        if not reg:
            return False, "the registry signal was not reported as absent"
        if reg[0]["kind"] != "channel-blind":
            return False, ("the registry signal is reported as %r, but on "
                           "Linux it is not observable at all, so it must "
                           "be channel-blind" % reg[0]["kind"])
        print("absent signals: %d" % len(absent))
        for a in absent:
            print("  [%s] %-32s %s" % (a["kind"], a["name"],
                                       a["reason"][:90]))
        return True, ("all %d absent signals carry a reason and a kind, "
                      "and the registry signal is correctly reported as "
                      "channel-blind on Linux" % len(absent))
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


def regression_parser_openat():
    """The file parser must see openat() and know O_WRONLY is a write.

    MEASURED 2026-12-10: the parser read openat's path from args[0],
    which is the DIRFD.  `_unquote("AT_FDCWD</sample>")` returns None, so
    the early return dropped EVERY openat event.  And the flags were read
    from args[1] (the path) instead of args[2], so an openat with
    O_WRONLY was classified as a READ.
    """
    import trace_parse
    tr = trace_parse.Trace()
    line = ('12345 openat(AT_FDCWD</sample>, "/etc/shadow", '
            'O_WRONLY|O_CREAT|O_TRUNC, 0666) = -1 ENOENT (No such file or '
            'directory)')
    import re
    m = trace_parse._LINE_RE.match(line)
    if not m:
        return False, "the trace line did not match the line pattern"
    rest = m.group(3).strip()
    cm = re.match(r"^([a-zA-Z0-9_]+)\((.*)$", rest)
    if not cm:
        return False, "the trace line did not match the call pattern"
    trace_parse._parse_syscall(tr, 12345, cm.group(1), cm.group(2), rest)
    if not tr.file_events:
        return False, ("the parser DROPPED the openat event entirely -- "
                       "this is the measured blind spot: openat is the "
                       "syscall modern Linux uses for almost every file "
                       "open")
    ev = tr.file_events[0]
    if ev.get("path") != "/etc/shadow":
        return False, ("the openat path was parsed as %r, expected "
                       "'/etc/shadow'" % ev.get("path"))
    if ev.get("kind") != "write":
        return False, ("an openat with O_WRONLY|O_CREAT was classified as "
                       "%r, expected 'write'" % ev.get("kind"))
    # And the read side: an O_RDONLY openat is a read.
    tr2 = trace_parse.Trace()
    line2 = ('12345 openat(AT_FDCWD</sample>, "/etc/hosts", O_RDONLY) = 3'
             '</etc/hosts>')
    m2 = trace_parse._LINE_RE.match(line2)
    rest2 = m2.group(3).strip()
    cm2 = re.match(r"^([a-zA-Z0-9_]+)\((.*)$", rest2)
    trace_parse._parse_syscall(tr2, 12345, cm2.group(1), cm2.group(2), rest2)
    if not tr2.file_events:
        return False, "the O_RDONLY openat was dropped"
    if tr2.file_events[0].get("kind") != "read":
        return False, ("an O_RDONLY openat was classified as %r, expected "
                       "'read'" % tr2.file_events[0].get("kind"))
    print("openat O_WRONLY -> %s %s" % (tr.file_events[0]["kind"],
                                         tr.file_events[0]["path"]))
    print("openat O_RDONLY -> %s %s" % (tr2.file_events[0]["kind"],
                                         tr2.file_events[0]["path"]))
    return True, ("openat is parsed with its path and its flags, and an "
                  "O_WRONLY open is a write while an O_RDONLY open is a "
                  "read")


def regression_split_syscall():
    """A syscall strace split across two lines must keep its outcome.

    MEASURED 2026-12-10: strace splits a syscall when it is interrupted
    or slow:

        2666374 connect(3<TCP:[...]>, {...inet_addr("1.1.1.1")}, 16 <unfinished ...>
        2666374 <... connect resumed>)          = -1 ENETUNREACH (Network is unreachable)

    The RETURN VALUE is on the RESUMED line.  The parser counted the
    resumed line and threw it away, so the connect's outcome was lost and
    the network channel reported an attempt with NO result -- which is
    exactly the finding the sandbox's isolation is supposed to produce.
    """
    import trace_parse
    import re
    tr = trace_parse.Trace()
    start = ('2666374 connect(3<TCP:[146414077]>, {sa_family=AF_INET, '
             'sin_port=htons(80), sin_addr=inet_addr("1.1.1.1")}, 16 '
             '<unfinished ...>')
    resumed = ('2666374 <... connect resumed>)          = -1 ENETUNREACH '
               '(Network is unreachable)')
    # The START line is an ordinary call line.
    m = trace_parse._LINE_RE.match(start)
    if not m:
        return False, "the start line did not match the line pattern"
    rest = m.group(3).strip()
    cm = re.match(r"^([a-zA-Z0-9_]+)\((.*)$", rest)
    if not cm:
        return False, "the start line did not match the call pattern"
    trace_parse._parse_syscall(tr, 2666374, cm.group(1), cm.group(2), rest)
    # The RESUMED line has its own branch in the parser, keyed on the
    # `<... NAME resumed>` marker.
    m2 = trace_parse._LINE_RE.match(resumed)
    if not m2:
        return False, "the resumed line did not match the line pattern"
    rest2 = m2.group(3).strip()
    if not rest2.startswith("<..."):
        return False, ("the resumed line did not start with '<...' -- the "
                       "parser's resumed branch would never see it")
    nm = re.search(r"<\.\.\.\s*([a-zA-Z0-9_]+)\s+resumed>", rest2)
    if not nm or nm.group(1) != "connect":
        return False, ("the resumed line's syscall name was not recovered "
                       "as 'connect'")
    trace_parse._parse_resumed(tr, 2666374, nm.group(1), rest2)
    conns = [e for e in tr.network_events if e.get("kind") == "connect"]
    if not conns:
        return False, "the split connect was dropped entirely"
    ev = conns[0]
    if ev.get("ret") != "-1":
        return False, ("the split connect has ret %r, expected '-1' -- the "
                       "return value on the resumed line was lost"
                       % ev.get("ret"))
    if ev.get("errno") != "ENETUNREACH":
        return False, ("the split connect has errno %r, expected "
                       "'ENETUNREACH'" % ev.get("errno"))
    print("split connect -> ret=%s errno=%s peer=%s"
          % (ev.get("ret"), ev.get("errno"), ev.get("peer")))
    return True, ("a syscall split across two lines keeps its return "
                  "value and its errno, so a blocked connect is "
                  "reported as blocked")


def regression_every_rule_can_fire():
    """Every rule in the table must be REACHABLE, and provably so.

    MEASURED 2026-12-10: `network.connect.succeeded` was in SIGNAL_RULES
    with a rule text and a title, but nothing ever ADDED it -- so it
    could never appear in a report.  Its absence was then reported as
    "the channel was populated and this behaviour was not observed",
    which is a false statement: the rule was DEAD, not the behaviour
    absent.  The connect's outcome was also read from the wrong key
    ("ret" instead of "result"), so even a manual `add` would have
    computed an empty success set.

    This item checks both halves:
      1. every rule in the table has a derivation that can produce it
         (checked by BUILDING a report that contains the triggering
         evidence for each rule and requiring the rule to appear);
      2. the rules that could not fire are not reported as merely
         "not observed".
    """
    import behaviour
    import re

    # --- half 1: every rule is reachable from SOME report.
    #
    # The trigger for each rule, as the evidence the rule names.
    triggers = {
        "network.connect.attempt": {"peer": "inet://1.1.1.1:80",
                                    "result": "-1", "errno": "ENETUNREACH"},
        "network.connect.succeeded": {"peer": "inet://1.1.1.1:80",
                                      "result": "0", "errno": None},
        "network.connect.external": {"peer": "inet://1.1.1.1:80",
                                     "result": "-1", "errno": "ENETUNREACH"},
        "network.dns.resolution": {"api": "getaddrinfo", "hosts": ["x"]},
        "network.listener": {"kind": "listen"},
        "process.exec": {"kind": "execve", "path": "/bin/sh"},
        "process.fork": {"kind": "clone"},
        "persistence.location": {"kind": "write",
                                 "path": "/root/.g4-autostart/cron.d/x"},
        "persistence.startup": {"kind": "write",
                                 "path": "/etc/cron.d/g4-beacon"},
        "collection.read.sensitive": {"kind": "read", "path": "/root/.ssh/id_rsa"},
        "defense.evasion": {"kind": "ptrace"},
        "discovery.environment": {"kind": "getenv"},
        "evasion.rename": {"kind": "rename", "path": "/tmp/x", "path2": "/tmp/y"},
        "permissions.changed": {"kind": "chmod", "path": "/tmp/x"},
        "registry.write": {"kind": "write", "path": "/tmp/x"},
    }
    missing = sorted(set(behaviour.SIGNAL_RULES) - set(triggers))
    if missing:
        return False, ("these rules have no trigger in this check, so this "
                       "item cannot prove they are reachable: %s"
                       % ", ".join(missing))
    dead = []
    for name, trig in sorted(triggers.items()):
        rep = _synthetic_report(trig)
        got = {s["name"] for s in behaviour.derive_signals(rep)}
        if name not in got:
            dead.append(name)
    if dead:
        return False, ("these rules CANNOT FIRE -- they are in the table "
                       "but no report can produce them, so their absence "
                       "would be reported as an absent behaviour instead "
                       "of a dead rule: %s" % ", ".join(dead))
    print("all %d rules are reachable from a report that contains the "
          "evidence each names" % len(triggers))

    # --- half 2: the source itself must not contain a rule that is
    # never added.  This is the check that would have caught the dead
    # rule at the moment it was written.
    import os
    src = open(os.path.join(TOOLS, "behaviour.py")).read()
    added = set(re.findall(r'add\("([a-z.]+)"', src))
    table = set(behaviour.SIGNAL_RULES)
    unadded = sorted(table - added)
    if unadded:
        return False, ("these rules are in the table but nothing ADDS "
                       "them, so they can never fire: %s"
                       % ", ".join(unadded))
    return True, ("all %d rules are reachable, and every rule in the "
                  "table has a derivation that adds it" % len(table))


def _synthetic_report(trig):
    """A minimal report that carries ONE piece of evidence."""
    import behaviour
    net_events = []
    api_hist = {}
    api_args = {}
    file_events = []
    proc_events = []
    kind = trig.get("kind")
    if "peer" in trig:
        net_events.append({"kind": "connect", "peer": trig["peer"],
                            "result": trig.get("result"),
                            "errno": trig.get("errno")})
    if trig.get("kind") == "listen":
        # A listen() is a NETWORK event, not a file or process one.
        net_events.append({"kind": "listen", "peer": None,
                            "result": "0", "errno": None})
    if trig.get("api"):
        api_hist[trig["api"]] = 1
        api_args[trig["api"]] = trig.get("hosts", [])
    if kind == "execve":
        proc_events.append({"kind": "execve", "path": trig["path"]})
    if kind == "clone":
        proc_events.append({"kind": "clone"})
    if kind in ("write", "read"):
        file_events.append({"kind": kind, "path": trig["path"]})
    if kind == "rename":
        file_events.append({"kind": "rename", "path": trig["path"],
                            "path2": trig.get("path2")})
    if kind == "chmod":
        # The parser classifies chmod as kind "metadata" with the
        # syscall name carried separately.
        file_events.append({"kind": "metadata", "path": trig["path"],
                            "syscall": "chmod"})
    if kind == "ptrace":
        api_hist["ptrace"] = 1
    if kind == "getenv":
        api_hist["getenv"] = 1
    # The process tree: `process.exec` reads the tree's nodes (each with
    # the program the process exec'd), and `process.fork` reads the
    # nodes' children.  A node's own exec may be the SAMPLE's, so an
    # exec signal needs a node that exec'd something else.
    tree_nodes = {}
    if kind == "execve":
        tree_nodes["2"] = {"pid": 2, "exec": "/sample/s",
                           "children": [3], "parent": None}
        tree_nodes["3"] = {"pid": 3, "exec": trig["path"],
                           "children": [], "parent": 2}
    if kind == "clone":
        tree_nodes["2"] = {"pid": 2, "exec": "/sample/s",
                           "children": [3], "parent": None}
        tree_nodes["3"] = {"pid": 3, "exec": None,
                           "children": [], "parent": 2}
    return {"channels": {
        "network": {"total_events": len(net_events), "events": net_events,
                    "connect_attempts": net_events},
        "api_calls": {"total": sum(api_hist.values()), "histogram": api_hist,
                      "arguments": api_args, "channel_reachable": True},
        "file": {"total_events": len(file_events), "events": file_events,
                 # The report flattens the events into three PATH lists;
                 # the behaviour layer reads the events for the kind and
                 # the lists for the paths.
                 "reads": [e["path"] for e in file_events
                           if e["kind"] == "read"],
                 "writes": [e["path"] for e in file_events
                            if e["kind"] == "write"]},
        "registry": {"total_events": len(file_events),
                     "events": file_events},
        "process": {"total_events": len(proc_events),
                    "events": proc_events,
                    "tree": {"nodes": tree_nodes}},
    }}


# ---------------------------------------------------------------- teeth

#: The reverts.  Each removes ONE capability, and the check must FAIL on
#: the reverted tree.
TEETH = [
    ("the openat path", [
        ('path = _unquote(args[1]) if len(args) > 1 else None',
         'path = _unquote(args[0]) if args else None'),
    ], "openat", "trace_parse.py"),
    ("the O_WRONLY classification", [
        ('flag_arg = args[2] if len(args) > 2 else ""',
         'flag_arg = args[1] if len(args) > 1 else ""'),
    ], "openat_flags", "trace_parse.py"),
    ("the startup-path rule", [
        ('STARTUP_HINTS = (\n    "cron", "crontab", "systemd", "init.d", "rc.local", "profile.d",\n    "autostart", "bashrc", "bash_profile", ".profile",\n    "system32/startup", "currentversion/run",\n)',
         'STARTUP_HINTS = ()'),
    ], "startup", "behaviour.py"),
    ("the credentials-path rule", [
        ('SENSITIVE_HINTS = (\n    "/home/", "/root/", "id_rsa", "id_ed25519", ".ssh/", ".aws/",\n    ".config/", "credentials", ".netrc", "shadow", ".gnupg",\n)',
         'SENSITIVE_HINTS = ()'),
    ], "sensitive", "behaviour.py"),
    ("the anti-analysis rule", [
        ('EVASION_APIS = ("ptrace",)', 'EVASION_APIS = ()'),
    ], "evasion", "behaviour.py"),
    ("the zero-behaviour verdict", [
        ('    if not signals:\n', '    if False:\n'),
    ], "zero", "verdict.py"),
    ("the resumed-syscall outcome", [
        ('    _fill_outcome(tr, pid, name, ret, errno, rest)',
         '    return'),
    ], "resumed", "trace_parse.py"),
    ("the successful-connect rule", [
        ('    if succeeded:\n', '    if False:\n'),
    ], "succeeded", "behaviour.py"),
    ("the connect-outcome key", [
        ('    for key in ("result", "ret"):\n', '    for key in ("ret",):\n'),
    ], "connectkey", "behaviour.py"),
    ("the indicator's connect outcome", [
        ('            ret = att.get("result", att.get("ret"))\n',
         '            ret = att.get("ret")\n'),
    ], "indkey", "layers.py"),
]


def _teeth_openat(mod, tmp, module_name):
    """The openat path revert must make the openat check fail."""
    import trace_parse
    tr = trace_parse.Trace()
    import re
    line = ('12345 openat(AT_FDCWD</sample>, "/etc/shadow", '
            'O_WRONLY|O_CREAT|O_TRUNC, 0666) = -1 ENOENT (No such file or '
            'directory)')
    m = trace_parse._LINE_RE.match(line)
    rest = m.group(3).strip()
    cm = re.match(r"^([a-zA-Z0-9_]+)\((.*)$", rest)
    trace_parse._parse_syscall(tr, 12345, cm.group(1), cm.group(2), rest)
    if not tr.file_events:
        return False, "the openat event was dropped"
    if tr.file_events[0].get("path") != "/etc/shadow":
        return False, ("the openat path was parsed as %r"
                       % tr.file_events[0].get("path"))
    return True, "the openat path is parsed"


def _teeth_openat_flags(mod, tmp, module_name):
    """The flag-position revert must make the openat check fail."""
    import trace_parse
    tr = trace_parse.Trace()
    import re
    line = ('12345 openat(AT_FDCWD</sample>, "/etc/shadow", '
            'O_WRONLY|O_CREAT|O_TRUNC, 0666) = -1 ENOENT (No such file or '
            'directory)')
    m = trace_parse._LINE_RE.match(line)
    rest = m.group(3).strip()
    cm = re.match(r"^([a-zA-Z0-9_]+)\((.*)$", rest)
    trace_parse._parse_syscall(tr, 12345, cm.group(1), cm.group(2), rest)
    if not tr.file_events:
        return False, "the openat event was dropped"
    if tr.file_events[0].get("kind") != "write":
        return False, ("the O_WRONLY openat was classified as %r"
                       % tr.file_events[0].get("kind"))
    return True, "the O_WRONLY openat is a write"


def _teeth_startup(mod, tmp, module_name):
    """The startup-hint revert must make the behaviour sample lose it.

    CONVENTION: this check returns ok=True when the capability is STILL
    PRESENT.  The teeth loop requires ok=False on the reverted tree, so
    a revert that removes the capability makes this return False.
    """
    import g4_run
    import g4_report
    exe = _ensure_behaviour()
    if exe is None:
        return False, "the behaviour sample could not be built"
    run = g4_run.run_sample(exe, [], workdir=os.path.join(tmp, "t_startup"),
                            timeout=120)
    rep = g4_report.build_report(run)
    names = {s["name"] for s in (rep.get("behaviour") or {}).get("signals")
             or []}
    if "persistence.startup" in names:
        return True, "the startup signal is still derived"
    return False, "the startup signal is NOT derived (the rule is gone)"


def _teeth_sensitive(mod, tmp, module_name):
    import g4_run
    import g4_report
    exe = _ensure_behaviour()
    if exe is None:
        return False, "the behaviour sample could not be built"
    run = g4_run.run_sample(exe, [], workdir=os.path.join(tmp, "t_sens"),
                            timeout=120)
    rep = g4_report.build_report(run)
    names = {s["name"] for s in (rep.get("behaviour") or {}).get("signals")
             or []}
    if "collection.read.sensitive" in names:
        return True, "the sensitive-read signal is still derived"
    return False, ("the sensitive-read signal is NOT derived (the rule is "
                   "gone)")


def _teeth_evasion(mod, tmp, module_name):
    import g4_run
    import g4_report
    exe = _ensure_behaviour()
    if exe is None:
        return False, "the behaviour sample could not be built"
    run = g4_run.run_sample(exe, [], workdir=os.path.join(tmp, "t_evas"),
                            timeout=120)
    rep = g4_report.build_report(run)
    names = {s["name"] for s in (rep.get("behaviour") or {}).get("signals")
             or []}
    if "defense.evasion" in names:
        return True, "the anti-analysis signal is still derived"
    return False, ("the anti-analysis signal is NOT derived (the rule is "
                   "gone)")


def _teeth_zero(mod, tmp, module_name):
    """The zero-behaviour revert must make the idle sample judgeable.

    With the `if not signals:` branch disabled, a zero-behaviour sample
    falls through to the "no strong signal" case and is judged BENIGN --
    which is exactly the claim the gap forbids.
    """
    import g4_run
    import g4_report
    exe = _ensure_idle(tmp)
    if exe is None:
        return False, "the idle sample could not be built"
    run = g4_run.run_sample(exe, [], workdir=os.path.join(tmp, "t_zero"),
                            timeout=120)
    rep = g4_report.build_report(run)
    sv = rep.get("sample_verdict") or {}
    if sv.get("verdict") == "UNDETERMINED":
        return True, "the zero-behaviour sample is still UNDETERMINED"
    return False, ("the zero-behaviour sample is judged %r, not "
                   "UNDETERMINED" % sv.get("verdict"))


def _teeth_resumed(mod, tmp, module_name):
    """The resumed-outcome revert must make the split connect lose its result.

    CONVENTION: True means the capability is STILL PRESENT.
    """
    import trace_parse
    import re
    tr = trace_parse.Trace()
    start = ('2666374 connect(3<TCP:[146414077]>, {sa_family=AF_INET, '
             'sin_port=htons(80), sin_addr=inet_addr("1.1.1.1")}, 16 '
             '<unfinished ...>')
    resumed = ('2666374 <... connect resumed>)          = -1 ENETUNREACH '
               '(Network is unreachable)')
    m = trace_parse._LINE_RE.match(start)
    rest = m.group(3).strip()
    cm = re.match(r"^([a-zA-Z0-9_]+)\((.*)$", rest)
    trace_parse._parse_syscall(tr, 2666374, cm.group(1), cm.group(2), rest)
    m2 = trace_parse._LINE_RE.match(resumed)
    rest2 = m2.group(3).strip()
    nm = re.search(r"<\.\.\.\s*([a-zA-Z0-9_]+)\s+resumed>", rest2)
    trace_parse._parse_resumed(tr, 2666374, nm.group(1), rest2)
    conns = [e for e in tr.network_events if e.get("kind") == "connect"]
    if not conns:
        return False, "the split connect was dropped"
    if conns[0].get("ret") == "-1" and conns[0].get("errno") == "ENETUNREACH":
        return True, "the split connect still keeps its outcome"
    return False, ("the split connect has ret=%r errno=%r -- the outcome on "
                   "the resumed line was lost" % (conns[0].get("ret"),
                                                   conns[0].get("errno")))


def _teeth_succeeded(mod, tmp, module_name):
    """The successful-connect revert must make the rule stop firing.

    CONVENTION: True means the capability is STILL PRESENT.
    """
    import behaviour
    rep = {"channels": {
        "network": {"total_events": 3, "events": [],
                    "connect_attempts": [{"peer": "inet://1.1.1.1:80",
                                          "result": "0", "errno": None}]},
        "api": {}, "file": {}, "registry": {}, "process": {}}}
    names = {s["name"] for s in behaviour.derive_signals(rep)}
    if "network.connect.succeeded" in names:
        return True, "the successful-connect signal is still derived"
    return False, ("the successful-connect signal is NOT derived (the rule "
                   "is gone)")


def _teeth_connectkey(mod, tmp, module_name):
    """The connect-outcome-key revert must make a success read as a failure.

    CONVENTION: True means the capability is STILL PRESENT.
    """
    import behaviour
    rep = {"channels": {
        "network": {"total_events": 3, "events": [],
                    "connect_attempts": [{"peer": "inet://1.1.1.1:80",
                                          "result": "0", "errno": None}]},
        "api_calls": {}, "file": {}, "registry": {}, "process": {}}}
    sigs = {s["name"]: s for s in behaviour.derive_signals(rep)}
    sig = sigs.get("network.connect.succeeded")
    if sig is None:
        return False, ("the successful-connect signal is NOT derived -- the "
                       "outcome key is wrong")
    ev = sig["evidence"].get("succeeded") or []
    if ev and ev[0].get("result") == "0":
        return True, "the successful connect is still read as a success"
    return False, ("the successful connect was read as %r -- the outcome "
                   "key is wrong" % ev)


def _teeth_indkey(mod, tmp, module_name):
    """The indicator's connect-outcome revert must make a success read
    as a failure.

    CONVENTION: True means the capability is STILL PRESENT.
    """
    import layers
    rep = {"channels": {
        "network": {"connect_attempts": [{"peer": "inet://1.1.1.1:80",
                                          "result": "0", "errno": None}],
                    "events": []},
        "api_calls": {}, "file": {}, "registry": {}, "process": {}}}
    inds = layers.build_indicators(rep)
    for i in inds:
        if i.get("type") == "network-peer":
            if "succeeded" in str(i.get("detail")):
                return True, "the indicator still reports the connect as " \
                             "succeeded"
            return False, ("the indicator reports the connect as %r -- the "
                           "outcome key is wrong" % i.get("detail"))
    return False, "the network-peer indicator was not produced"


_TEETH_CHECKS = {
    "openat": _teeth_openat,
    "openat_flags": _teeth_openat_flags,
    "startup": _teeth_startup,
    "sensitive": _teeth_sensitive,
    "evasion": _teeth_evasion,
    "zero": _teeth_zero,
    "resumed": _teeth_resumed,
    "succeeded": _teeth_succeeded,
    "connectkey": _teeth_connectkey,
    "indkey": _teeth_indkey,
}

#: What each revert is EXPECTED to make the check do.  A revert that
#: makes the check fail in some other way is a false kill and the teeth
#: item must say so.
_TEETH_EXPECTED_ERROR = {
    "openat": "no such file",
    "openat_flags": "expected 'write'",
    "startup": "still derived",
    "sensitive": "still derived",
    "evasion": "still derived",
    "zero": "still UNDETERMINED",
    "resumed": "the outcome on",
    "succeeded": "still derived",
    "connectkey": "outcome key is wrong",
    "indkey": "outcome key is wrong",
}


def regression_six_layers():
    """The six-layer report must carry all six layers, each checkable.

    The layers are the dig report's: Verdict -> ATT&CK mapping ->
    indicator list -> process tree -> network flows -> attachments.  A
    layer that is PRESENT but EMPTY is not a layer, so each one must
    carry something -- except the network flows on a sample that made
    no network call, which must be PRESENT and EXPLAINED rather than
    absent.
    """
    import tempfile
    tmp = tempfile.mkdtemp(prefix="g4-beh-six-")
    try:
        exe = _ensure_behaviour()
        if exe is None:
            return False, "the behaviour sample could not be built"
        rep, run = _run(exe, "behaviour", tmp)

        # Layer 1: the verdict.
        sv = rep.get("sample_verdict") or {}
        if not sv.get("verdict"):
            return False, "layer 1 (the verdict) is missing"

        # Layer 2: the ATT&CK mapping, each entry citing its signal.
        attack = rep.get("attack") or []
        if not attack:
            return False, "layer 2 (the ATT&CK mapping) is empty"
        sig_names = {s["name"] for s in (rep.get("behaviour") or {}).get("signals")
                     or []}
        for a in attack:
            if not a.get("supported_by"):
                return False, ("the technique %s cites no supporting "
                               "signal, so nobody can check it"
                               % a.get("technique_id"))
            for s in a["supported_by"]:
                if s not in sig_names:
                    return False, ("the technique %s cites the signal %r, "
                                   "which was NOT observed"
                                   % (a.get("technique_id"), s))

        # Layer 3: the indicator list.
        inds = rep.get("indicators") or []
        if not inds:
            return False, "layer 3 (the indicator list) is empty"
        if not any(i["type"] == "sha256" and len(i["value"]) == 64
                   for i in inds):
            return False, ("the indicator list carries no SHA-256 of the "
                           "sample, so nothing in it names the artefact")
        for i in inds:
            if not i.get("channel"):
                return False, ("the indicator %r carries no channel, so "
                               "it cannot be checked" % i["value"])

        # Layer 4: the process tree.
        tree = (rep.get("channels") or {}).get("process", {}).get("tree")
        if not tree or not tree.get("nodes"):
            return False, "layer 4 (the process tree) is empty"

        # Layer 5: the network flows -- present, even when empty.
        flows = rep.get("flows")
        if not flows:
            return False, "layer 5 (the network flows) is missing"
        for sect in ("dns", "http", "tcp"):
            if sect not in flows:
                return False, ("the network flows have no %s section" % sect)
        if not flows.get("note"):
            return False, ("the network flows carry no note, so a reader "
                           "cannot tell an empty HTTP layer from an "
                           "unexamined one")

        # Layer 6: the attachments, each hashed.
        atts = rep.get("attachments") or []
        if not atts:
            return False, "layer 6 (the attachments) is empty"
        for a in atts:
            if not a.get("sha256") or len(a["sha256"]) != 64:
                return False, ("the attachment %r carries no SHA-256, so "
                               "it is just a filename" % a.get("name"))
            if not a.get("bytes"):
                return False, ("the attachment %r carries no size"
                               % a.get("name"))

        print("layer 1 verdict      : %s" % sv.get("verdict"))
        print("layer 2 attack       : %d technique(s), each citing a "
              "signal" % len(attack))
        for a in attack:
            print("    %-12s %s <- %s" % (a["technique_id"], a["technique"],
                                           ", ".join(a["supported_by"])))
        print("layer 3 indicators   : %d" % len(inds))
        print("layer 4 process tree : %d process(es)"
              % len(tree.get("nodes") or {}))
        print("layer 5 flows        : dns=%d http=%d tcp=%d"
              % (len(flows["dns"]), len(flows["http"]), len(flows["tcp"])))
        print("layer 6 attachments  : %d, each hashed"
              % len(atts))
        return True, ("all six layers are present and checkable: the "
                      "verdict, %d ATT&CK techniques each citing an "
                      "observed signal, %d indicators, a %d-process tree, "
                      "normalised flows, and %d hashed attachments"
                      % (len(attack), len(inds),
                         len(tree.get("nodes") or {}), len(atts)))
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


def regression_teeth():
    """Each derivation must FAIL when its capability is removed."""
    import importlib.util
    import shutil
    import tempfile
    tmp = tempfile.mkdtemp(prefix="g4-beh-teeth-")
    results = []
    try:
        for label, edits, check_name, module_name in TEETH:
            src = os.path.join(TOOLS, module_name)
            with open(src) as fh:
                original = fh.read()
            reverted = original
            applied = 0
            for old, new in edits:
                if old not in reverted:
                    results.append((label, False,
                                    "the revert pattern was not found in "
                                    "%s -- the test is not measuring what "
                                    "it claims" % module_name))
                    reverted = None
                    break
                reverted = reverted.replace(old, new, 1)
                applied += 1
            if reverted is None:
                continue
            # Write the reverted module into a directory that comes
            # FIRST on sys.path, so the reverted copy is the one imported.
            #
            # MEASURED 2026-12-10: the first version imported the
            # reverted module and then re-imported its SIBLINGS from the
            # real TOOLS directory -- which overwrote the reverted
            # module in sys.modules when the sibling had the same name,
            # and in any case loaded the reverted module's dependencies
            # from the UNREVERTED tree.  So the revert had no effect and
            # every check passed on the reverted tree: a false pass.
            #
            # The fix: the reverted module AND every module it depends
            # on are loaded from the sandbox directory, so the whole
            # tree under test is the reverted one.
            sandbox_dir = os.path.join(tmp, "revert_" + check_name)
            os.makedirs(sandbox_dir, exist_ok=True)
            with open(os.path.join(sandbox_dir, module_name), "w") as fh:
                fh.write(reverted)
            # Copy the SIBLINGS into the sandbox dir UNCHANGED, so the
            # reverted module's imports resolve to the sandbox dir first.
            #
            # MEASURED 2026-12-10: the skip test compared the sibling's
            # NAME ("trace_parse") with the module's FILE NAME
            # ("trace_parse.py"), so it never matched -- and the copy
            # OVERWROTE the reverted file with the original.  The revert
            # was therefore never in force, and the check passed on the
            # reverted tree: a false pass, and the teeth item said so.
            for sibling in ("trace_parse", "behaviour", "verdict",
                            "layers", "g4_report"):
                if sibling + ".py" == module_name:
                    continue
                shutil.copyfile(os.path.join(TOOLS, sibling + ".py"),
                                os.path.join(sandbox_dir, sibling + ".py"))
            sys.path.insert(0, sandbox_dir)
            old_modules = {k: v for k, v in sys.modules.items()
                           if k in ("behaviour", "verdict", "trace_parse",
                                    "layers", "g4_report")}
            for k in old_modules:
                sys.modules.pop(k, None)
            try:
                # Import the reverted module by name, so its own imports
                # of the siblings resolve through sys.path -- which now
                # has the sandbox dir FIRST.
                mod = __import__(module_name[:-3])   # strip the .py
                # Load the SIBLINGS from the sandbox dir too, and CACHE
                # them in sys.modules.  This matters because g4_run
                # inserts the real TOOLS directory at the FRONT of
                # sys.path when it is imported, so any module not already
                # cached would resolve to the UNREVERTED copy.
                for sibling in ("trace_parse", "behaviour", "verdict",
                                "layers", "g4_report"):
                    __import__(sibling)
                fn = _TEETH_CHECKS.get(check_name)
                if fn is None:
                    results.append((label, False, "no check for %r"
                                    % check_name))
                    continue
                ok, detail = fn(mod, tmp, module_name)
                if ok:
                    results.append((label, False,
                                    "the check PASSED on the reverted tree "
                                    "-- the revert has no teeth: %s" % detail))
                else:
                    results.append((label, True,
                                    "the check failed as required (%s)"
                                    % detail))
            except Exception as exc:
                # A revert that makes the code RAISE is a kill for the
                # WRONG reason unless the raise is the intended one.
                #
                # MEASURED 2026-12-10: the first version treated any
                # exception as a successful kill, and every revert raised
                # ModuleNotFoundError -- a bug in the test's own module
                # loading, not the capability's removal.  All six teeth
                # were FALSE KILLS, and the item passed.  A kill must
                # name the reason it expected.
                expected = _TEETH_EXPECTED_ERROR.get(check_name)
                if expected and expected.lower() in \
                        ("%s: %s" % (type(exc).__name__, exc)).lower():
                    results.append((label, True,
                                    "the check failed as required (%s: %s)"
                                    % (type(exc).__name__, exc)))
                else:
                    results.append((label, False,
                                    "the reverted tree raised %s: %s -- a "
                                    "FAILURE FOR THE WRONG REASON (expected "
                                    "%r)"
                                    % (type(exc).__name__, exc, expected)))
            finally:
                for k in ("behaviour", "verdict", "trace_parse", "layers",
                         "g4_report"):
                    sys.modules.pop(k, None)
                sys.modules.update(old_modules)
                try:
                    sys.path.remove(sandbox_dir)
                except ValueError:
                    pass
        for label, ok, detail in results:
            print("%-28s %s" % (label, detail))
        bad = [r for r in results if not r[1]]
        if not results:
            return False, "no teeth were exercised at all"
        if bad:
            return False, _detail(
                "these reverts left the check PASSING, so the derivation "
                "has no teeth:", *[r[0] for r in bad])
        return True, ("all %d reverts made their check fail, each for the "
                      "right reason" % len(results))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
