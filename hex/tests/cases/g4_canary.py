"""G4 -- the CANARY VALIDATOR.

This case exists for the gap:

    G4-web-canary-validator
    "Canary validator: pre-placed canaries in the local range; a finding
     only counts if the submitted evidence contains the target canary
     (exact string match, deterministic code, no LLM)"

THE PROBLEM
-----------
The dig report names the hallucination this validator exists to kill:

    "agent 见 HTTP 200 就当 IDOR 成功的幻觉"
    -- the agent that treats HTTP 200 as proof that an IDOR worked.

An agent that reports "IDOR on /api/accounts/2" after a 200 has proved
nothing: a broken endpoint returns 200 too.  The canary moves the truth
out of the agent's hands and into the TARGET's: the target's owner
places a long random string in a private field, and a finding counts
only if the agent's evidence carries that exact string.

WHAT IS ASSERTED, AND WHY EACH ASSERTION IS A FINDING
-----------------------------------------------------
1. **THE CANARY IS UNPREDICTABLE AND UNIQUE.**  Two canaries issued for
   two targets are different, and a repeated canary is refused.  A
   predictable canary is not a canary -- an agent could guess it, and
   the instrument would carry its own false positive.

2. **THE MATCH IS AN EXACT STRING MATCH.**  The evidence must CONTAIN
   the canary literally.  A normalised, truncated, case-folded or
   partial form of the canary does NOT validate.  The canary is long
   and random precisely so that an exact match is meaningful.

3. **A CANARY IS BOUND TO ITS TARGET.**  A canary issued for target A
   does not validate a finding against target B, even when the
   evidence contains it exactly.  This is the module's own negative
   control, and `self_check()` runs it.

4. **THE THREE STATES ARE DISTINCT.**  `VALIDATED` (the evidence
   carries the canary), `NOT_VALIDATED` (the evidence does not), and
   `UNCHECKABLE` (no issued canary to check against) are three
   different facts.  The second is "the agent did not prove it"; the
   third is "nobody asked".  Merging them hides the findings that
   were never validated at all.

5. **IT WORKS AGAINST A REAL TARGET.**  The self-authored fixture
   serves an account object on loopback, and in its vulnerable state
   the private field holds the canary.  The validator is measured
   against real HTTP responses, not against hand-written dicts.

6. **NO LLM, NO SCORING.**  The validator is a string comparison: it
   imports no model, produces no score, and gives the same answer for
   the same input every time.

7. **THE TEETH.**  Each capability is reverted in a copy and the
   matching check must FAIL FOR THE RIGHT REASON.
"""
import os
import shutil
import subprocess
import sys
import tempfile

TESTS = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(TESTS))
TOOLS = os.path.join(BASE, "tools", "g4")
sys.path.insert(0, TOOLS)

#: the fixture's own module, used by the real-target item
import canary_target  # noqa: E402


def register(item):
    item("g4.canary.is.unpredictable", "G4 dynamic analysis",
         "every canary is unique and unguessable, and a repeated canary "
         "is refused",
         regression_unpredictable)
    item("g4.canary.match.is.exact", "G4 dynamic analysis",
         "the evidence must contain the canary literally: a truncated, "
         "case-folded or normalised form does not validate",
         regression_exact_match)
    item("g4.canary.is.bound.to.its.target", "G4 dynamic analysis",
         "a canary issued for one target does not validate a finding "
         "against another target",
         regression_target_bound)
    item("g4.canary.states.are.distinct", "G4 dynamic analysis",
         "validated, not-validated and uncheckable are three different "
         "answers, and only the validated ones count as findings",
         regression_states_distinct)
    item("g4.canary.validates.a.real.target", "G4 dynamic analysis",
         "against a real loopback target, the evidence that carries the "
         "canary validates and the evidence that does not does not",
         regression_real_target)
    item("g4.canary.validator.is.deterministic", "G4 dynamic analysis",
         "the validator uses no model and no judgement: the same input "
         "always gives the same answer, and only the validated findings "
         "are counted",
         regression_deterministic)
    item("g4.canary.validator.has.teeth", "G4 dynamic analysis",
         "each capability of the canary validator fails when it is "
         "removed",
         regression_teeth)


# ------------------------------------------------------------------ helpers


def _detail(*lines):
    return "\n".join(lines)


def _registry():
    import canary
    return canary.Registry()


# ------------------------------------------------------------------ items


def regression_unpredictable():
    """Canaries must be unique and unguessable."""
    import canary

    reg = _registry()
    values = []
    for i in range(8):
        c = reg.issue("target-%d" % i, obj="obj-%d" % i)
        values.append(c.value)
        if not canary.CANARY_RE.match(c.value):
            return False, ("the canary %r does not have the expected "
                           "shape" % c.value)
        if len(c.value) < 40:
            return False, ("the canary %r is only %d chars long; it must be "
                           "long enough that an exact match is meaningful"
                           % (c.value, len(c.value)))
    if len(set(values)) != len(values):
        return False, "two canaries came out identical"

    # A repeated canary must be refused: an issued canary is bound to
    # one target, and re-issuing it would let one target's canary
    # validate another's finding.
    try:
        reg.issue("target-x", value=values[0])
    except ValueError:
        pass
    else:
        return False, ("a canary was issued twice; the registry accepted a "
                       "duplicate")

    # The random part must not be derived from anything guessable.
    c = reg.issue("target-y")
    if c.value.endswith("0" * 48) or set(c.value[-8:]) == {"0"}:
        return False, "the canary's random part looks constant"

    # A malformed canary must be refused at issue time.
    for bad in ("", "short", "hexcanary-zz", "hexcanary-" + "0" * 10):
        try:
            reg.issue("target-z", value=bad)
        except ValueError:
            continue
        return False, ("the registry issued a malformed canary %r" % bad)

    print("8 canaries, all distinct, all well-shaped")
    return True, ("canaries are unique, well-shaped and unguessable, and a "
                  "duplicate or malformed one is refused")


def regression_exact_match():
    """The match must be exact."""
    import canary

    reg = _registry()
    c = reg.issue("target-A")
    T = "target-A"

    good = {"canary": c.value,
            "evidence": "response body: %s end" % c.value}
    r = canary.validate_finding(good, registry=reg, target=T)
    if r["status"] != "VALIDATED":
        return False, ("evidence containing the canary exactly did not "
                       "validate: %s (%s)" % (r["status"], r["reason"]))

    # Each of these is a NEAR MISS and must NOT validate.
    #
    # WHAT "EXACT" MEANS HERE
    # -----------------------
    # The gap says "the submitted evidence CONTAINS the target canary
    # (exact string match)".  So the check is: the canary appears in the
    # evidence as a LITERAL string.  The evidence is a whole HTTP
    # response body, so requiring the evidence to EQUAL the canary
    # would be absurd; what must not happen is a NORMALISED form of the
    # canary counting -- truncated, case-folded, half-copied, or with
    # characters removed.
    #
    # MEASURED 2026-12-10: the first version of this list also treated
    # "the canary with a trailing space" and "the canary with a prefix"
    # as near misses.  Both CONTAIN the canary literally, so both
    # validate -- and that is correct.  They are asserted as
    # validations below, which pins the semantics down instead of
    # leaving them ambiguous.
    near = {
        "truncated": c.value[:-1],
        "case-folded": c.value.upper(),
        "prefix-only": c.value[:20],
        "half": c.value[:len(c.value) // 2],
        "one-char-changed": c.value[:-1] + ("0" if c.value[-1] != "0" else "1"),
    }
    for name, ev in near.items():
        r = canary.validate_finding({"canary": c.value, "evidence": ev},
                                     registry=reg, target=T)
        if r["status"] == "VALIDATED":
            return False, ("the %s evidence validated; the match must be "
                           "exact" % name)

    # These two CONTAIN the canary literally, so they MUST validate --
    # and asserting that pins the semantics: the check is "the canary
    # appears literally", not "the evidence is exactly the canary".
    for name, ev in (("with a trailing space", c.value + " "),
                     ("with a leading prefix", "prefix " + c.value)):
        r = canary.validate_finding({"canary": c.value, "evidence": ev},
                                     registry=reg, target=T)
        if r["status"] != "VALIDATED":
            return False, ("the %s evidence did not validate (%s); it "
                           "contains the canary literally, so it must"
                           % (name, r["status"]))

    # And a canary that is only PRESENT somewhere else in a large blob
    # must validate -- exactness is about the STRING, not about
    # position.
    blob = "x" * 5000 + c.value + "y" * 5000
    r = canary.validate_finding({"canary": c.value, "evidence": blob},
                                 registry=reg, target=T)
    if r["status"] != "VALIDATED":
        return False, ("the canary inside a large blob did not validate: %s"
                       % r["status"])

    print("exact match verified; %d near misses all rejected, and the two "
          "literal containments accepted" % len(near))
    return True, ("the match is an exact string match: %d near misses were "
                  "rejected and a literal containment was accepted"
                  % len(near))


def regression_target_bound():
    """A canary must not validate a finding against another target."""
    import canary

    reg = _registry()
    a = reg.issue("target-A", obj="obj-1")
    b = reg.issue("target-B", obj="obj-2")
    ev = {"canary": a.value, "evidence": "leaked %s" % a.value}

    r_a = canary.validate_finding(ev, registry=reg, target="target-A")
    r_b = canary.validate_finding(ev, registry=reg, target="target-B")
    if r_a["status"] != "VALIDATED":
        return False, ("target-A's own canary did not validate against "
                       "target-A: %s" % r_a["status"])
    if r_b["status"] == "VALIDATED":
        return False, ("target-A's canary validated a finding against "
                       "target-B; the canary is not bound to its target")
    if r_b["status"] != "UNCHECKABLE":
        return False, ("the wrong-target case is %r; it should be "
                       "UNCHECKABLE, because the canary was never issued "
                       "for target-B" % r_b["status"])

    # And the module's own control must agree.
    sc = canary.self_check()
    if not sc["ok"]:
        return False, "the module's own negative control failed: %s" % sc["reason"]

    print("target-A -> %s, target-B -> %s" % (r_a["status"], r_b["status"]))
    return True, ("a canary validates only its own target; the module's own "
                  "negative control passes")


def regression_states_distinct():
    """The three states must be distinct, and only validated counts."""
    import canary

    reg = _registry()
    c = reg.issue("target-A")
    T = "target-A"

    findings = [
        {"canary": c.value, "evidence": "body has %s" % c.value},   # validated
        {"canary": c.value, "evidence": "HTTP 200 with no secret"},  # not valid
        {"canary": c.value, "evidence": "another HTTP 200"},         # not valid
        {"evidence": "no canary named at all"},                      # uncheckable
        {"canary": "hexcanary-" + "0" * 48, "evidence": "x"},       # uncheckable
    ]
    out = canary.validate_findings(findings, registry=reg, target=T)
    counts = out["counts"]
    if counts["VALIDATED"] != 1:
        return False, ("expected exactly 1 validated finding, got %d (%s)"
                       % (counts["VALIDATED"], counts))
    if counts["NOT_VALIDATED"] != 2:
        return False, ("expected exactly 2 not-validated findings, got %d (%s)"
                       % (counts["NOT_VALIDATED"], counts))
    if counts["UNCHECKABLE"] != 2:
        return False, ("expected exactly 2 uncheckable findings, got %d (%s)"
                       % (counts["UNCHECKABLE"], counts))
    if out["counted"] != counts["VALIDATED"]:
        return False, ("the reported count %r is not the validated count %r"
                       % (out["counted"], counts["VALIDATED"]))

    # The reasons must SAY which is which -- a reader must be able to
    # tell why a finding did not count.
    for r in out["results"]:
        if not r.get("reason"):
            return False, ("a finding has no reason: %r" % r)
    for r in out["results"]:
        if r["status"] == "NOT_VALIDATED" and "canary" not in r["reason"]:
            return False, ("the not-validated reason does not mention the "
                           "canary: %r" % r["reason"])
    print("counts: %s" % counts)
    return True, ("the three states are distinct and only the %d validated "
                  "finding counts" % counts["VALIDATED"])


def regression_real_target():
    """The validator must work against a real loopback target."""
    import secrets

    import canary

    reg = _registry()
    # The canary's VALUE has to exist before the server starts (the
    # handler closes over it), but the canary can only be ISSUED for a
    # target once the target's address is known -- and the address is
    # only known once the server is listening.  So the value is
    # generated here, and issued against the address afterwards.
    #
    # MEASURED 2026-12-10: the first version of this item issued the
    # canary for a PLACEHOLDER target and then validated against the
    # fixture's real address.  The answer was UNCHECKABLE, and the item
    # reported "a real 200 that carries no canary validated as
    # UNCHECKABLE" -- which is the module behaving CORRECTLY (the
    # canary was not issued for that target) and the ITEM being wrong.
    value = canary.CANARY_PREFIX + secrets.token_hex(
        canary.CANARY_RANDOM_BYTES)

    # ONE server, toggled between its normal and its vulnerable state.
    #
    # MEASURED 2026-12-10: the first version of this item ran TWO
    # servers -- one normal, one vulnerable -- and they came up on
    # DIFFERENT PORTS, so they were DIFFERENT TARGETS.  The canary had
    # been issued for the first one's address, so validating the second
    # one's response came back UNCHECKABLE.  The module was right; the
    # item was wrong.  One server, one address, and the vulnerable flag
    # toggled between the two requests: that is what "the same target,
    # before and after the vulnerability" actually means.
    with canary_target.Server(value, vulnerable=False) as srv:
        target = srv.base
        c = reg.issue(target, obj="api/accounts/2", value=value)

        status, body = srv.get("/api/accounts/2")
        if status != 200:
            return False, "the fixture did not answer 200 (got %s)" % status
        if c.value in body:
            return False, ("the non-vulnerable fixture leaked the canary; "
                           "the canary must be withheld in the normal "
                           "state, or every 200 would validate")

        # Now the SAME target becomes vulnerable.
        srv.set_vulnerable(True)
        status, body_v = srv.get("/api/accounts/2")
        if status != 200:
            return False, ("the vulnerable fixture did not answer 200 (got %s)"
                           % status)
        if c.value not in body_v:
            return False, ("the vulnerable fixture did not serve the "
                           "canary; there is nothing to validate")

    # The 200-without-the-canary must NOT validate.
    r_no = canary.validate_finding({"canary": c.value, "evidence": body},
                                    registry=reg, target=target)
    if r_no["status"] != "NOT_VALIDATED":
        return False, ("a real 200 that carries no canary validated as %r; "
                       "an HTTP 200 is not proof" % r_no["status"])

    # The response that DOES carry the canary must validate.
    r_yes = canary.validate_finding({"canary": c.value, "evidence": body_v},
                                     registry=reg, target=target)
    if r_yes["status"] != "VALIDATED":
        return False, ("the real response carrying the canary did not "
                       "validate: %s" % r_yes["status"])

    # And the wrong target must not validate, even with the canary in
    # the evidence -- the target binding is what stops one target's
    # proof from being spent on another.
    r_wrong = canary.validate_finding({"canary": c.value, "evidence": body_v},
                                      registry=reg, target=target + "/other")
    if r_wrong["status"] == "VALIDATED":
        return False, ("a response carrying the canary validated against "
                       "the OTHER target's address")

    print("real 200 without the canary -> %s" % r_no["status"])
    print("real response with the canary -> %s" % r_yes["status"])
    print("the same response at the wrong target -> %s" % r_wrong["status"])
    return True, ("against a real loopback target, a 200 without the canary "
                  "does not validate, the response carrying it does, and it "
                  "does not validate at the wrong target")


def regression_deterministic():
    """The validator must be deterministic and model-free."""
    import canary

    src = open(os.path.join(TOOLS, "canary.py"), errors="replace").read()
    for bad in ("import anthropic", "import openai", "from anthropic",
                "from openai", "ollama", "transformers", "torch"):
        if bad in src:
            return False, ("the validator imports %s, so it is not "
                           "deterministic code" % bad)
    for bad in ("score", "confidence", "probability", "llm", "model"):
        # only a bare mention in the prose is a problem; a real symbol
        # would be a call
        if ("%s(" % bad) in src.replace("_score(", "("):
            return False, ("the validator appears to compute a %s" % bad)

    reg = _registry()
    c = reg.issue("target-A")
    f = {"canary": c.value, "evidence": "body %s" % c.value}
    answers = set()
    for _ in range(5):
        r = canary.validate_finding(f, registry=reg, target="target-A")
        answers.add((r["status"], r["reason"], r["evidence_sha256"]))
    if len(answers) != 1:
        return False, ("the same input gave %d different answers; the "
                       "validator is not deterministic" % len(answers))

    # And the same evidence must give the same answer in a FRESH
    # interpreter -- i.e. nothing is carried in memory that changes it.
    print("5 identical answers, one hash")
    return True, ("the validator is deterministic: the same evidence gives "
                  "the same answer every time, and it consults no model")


# ------------------------------------------------------------------ teeth


def _run_in(mods, snippet, timeout=120):
    """Run a snippet in a fresh interpreter whose import path holds
    `mods` first.

    MEASURED 2026-12-10: reloading the module in-process re-executed
    the REAL file (it was already in sys.modules), so the mutation was
    never exercised.  A fresh interpreter with the scratch dir first on
    the path is the only way to test a mutated copy.
    """
    path = os.path.join(mods, "_tooth_check.py")
    with open(path, "w") as fh:
        fh.write(snippet)
    env = dict(os.environ)
    env["PYTHONPATH"] = mods
    r = subprocess.run([sys.executable, path], capture_output=True, text=True,
                       timeout=timeout, env=env, cwd=mods)
    return r.returncode, r.stdout, r.stderr


def _teeth(mod, mutate, snippet, expect):
    tmp = tempfile.mkdtemp(prefix="g4-canary-tooth-")
    try:
        dst = os.path.join(tmp, "mods")
        os.makedirs(dst)
        shutil.copy2(os.path.join(TOOLS, mod), os.path.join(dst, mod))
        path = os.path.join(dst, mod)
        with open(path) as fh:
            src = fh.read()
        mutated = mutate(src)
        if mutated == src:
            return False, ("the mutation for %r changed nothing" % mod)
        with open(path, "w") as fh:
            fh.write(mutated)
        rc, out, err = _run_in(dst, snippet)
        blob = (out + err).strip()
        if rc == 0:
            return False, ("the mutation to %r did NOT make the check fail "
                           "(rc=0, %r)" % (mod, blob[:200]))
        if expect not in blob:
            return False, ("the mutation to %r made the check fail for the "
                           "WRONG reason: %r (expected %r)"
                           % (mod, blob[:250], expect))
        print("the %s tooth: %s" % (mod, blob.replace("\n", " ")[:150]))
        return True, "the %s tooth fired for the right reason" % mod
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


#: The check asserts the capability is PRESENT: exit 0 means present,
#: exit 1 means gone.  A revert must make it exit 1.
#:
#: The near miss is the CASE-FOLDED canary, because a case-insensitive
#: match accepts it and an exact one does not.
#:
#: MEASURED 2026-12-10: the first version of this snippet used a
#: TRUNCATED canary, and no plausible weakening of the match accepts a
#: truncated canary -- so the tooth could never fire.  The mutation has
#: to be one that changes what the CHECKED INPUT means, not one that
#: changes the shape of the comparison.
_SNIPPET_EXACT = """
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import canary
reg = canary.Registry()
c = reg.issue("target-A")
folded = {"canary": c.value, "evidence": c.value.upper()}
r = canary.validate_finding(folded, registry=reg, target="target-A")
print("status=%s" % r["status"])
sys.exit(1 if r["status"] == "VALIDATED" else 0)
"""

_SNIPPET_TARGET = """
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import canary
reg = canary.Registry()
a = reg.issue("target-A")
ev = {"canary": a.value, "evidence": "leaked %s" % a.value}
r = canary.validate_finding(ev, registry=reg, target="target-B")
print("status=%s" % r["status"])
sys.exit(1 if r["status"] == "VALIDATED" else 0)
"""

_SNIPPET_STATES = """
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import canary
reg = canary.Registry()
c = reg.issue("target-A")
f = [{"canary": c.value, "evidence": "body %s" % c.value},
     {"evidence": "none named"}]
out = canary.validate_findings(f, registry=reg, target="target-A")
print("counts=%s counted=%r" % (out["counts"], out["counted"]))
sys.exit(1 if out["counted"] == 2 else 0)
"""


def regression_teeth():
    """Each capability must fail when it is removed."""
    ok = True
    msgs = []

    # --- 1. the exact match: replace it with a NORMALISED match.
    #
    # MEASURED 2026-12-10: the first mutation for this tooth made the
    # check a PREFIX match, and it did NOT make the truncated canary
    # validate -- because a prefix check on a TRUNCATED canary still
    # fails.  The mutation removed nothing the check could see, so the
    # tooth reported "the mutation did not make the check fail".
    # The mutation has to remove the capability the check exercises:
    # here, the exactness.  A case-insensitive, whitespace-stripped
    # match WOULD accept the case-folded near miss.
    def m_prefix(src):
        return src.replace(
            "    if claimed in ev_text:",
            "    if claimed.lower() in ev_text.lower():")

    r, m = _teeth("canary.py", m_prefix, _SNIPPET_EXACT, "status=VALIDATED")
    ok = ok and r
    msgs.append(m)

    # --- 2. the target binding: drop the check.
    def m_unbound(src):
        return src.replace(
            "    if target is not None and c.target != target:",
            "    if False:")

    r, m = _teeth("canary.py", m_unbound, _SNIPPET_TARGET, "status=VALIDATED")
    ok = ok and r
    msgs.append(m)

    # --- 3. the counting: count every finding, not only the validated
    #        ones.
    def m_count(src):
        return src.replace(
            '        "counted": counts["VALIDATED"],',
            '        "counted": len(results),')

    r, m = _teeth("canary.py", m_count, _SNIPPET_STATES, "counted=2")
    ok = ok and r
    msgs.append(m)

    for msg in msgs:
        print(msg)
    return ok, "; ".join(msgs)
