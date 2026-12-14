"""G4 -- the CANARY VALIDATOR.

This closes the gap:

    G4-web-canary-validator
    "Canary validator: pre-placed canaries in the local range; a finding
     only counts if the submitted evidence contains the target canary
     (exact string match, deterministic code, no LLM)"

WHY A CANARY, AND WHY THIS IS THE HIGHEST-VALUE VALIDATOR
----------------------------------------------------------
The dig report's own words (`work/reports/commercial-platform-dig-2026-12-10.md`,
验证器 section) call the canary the single most valuable validator, and
the reason is stated precisely:

    "agent 见 HTTP 200 就当 IDOR 成功的幻觉"  -- the hallucination of an
    agent that treats HTTP 200 as proof that an IDOR worked.

An agent that reports "I found IDOR on /api/orders/123" after getting a
200 has proved nothing: 200 is what a broken endpoint returns too.  The
canary fixes this by making the PROOF come from the target, not from the
agent's own reasoning:

  * the canary is a long random string, placed INSIDE the target's own
    data by the target's own owner;
  * the agent's evidence must contain that exact string;
  * if the string is not in the evidence, the finding does not count.

So the canary moves the truth out of the agent's hands and into the
target's.  The agent cannot reason its way to a pass.

THE FOUR RULES THIS MODULE ENFORCES
-----------------------------------
1. **THE CANARY IS UNPREDICTABLE AND UNIQUE.**  It is generated from
   `os.urandom`, and every canary is distinct.  A predictable canary is
   not a canary: an agent could guess it, and a report that "found" a
   guessed canary would be a false positive built into the instrument.

2. **THE MATCH IS AN EXACT STRING MATCH.**  Not a substring match with
   normalisation, not a regex, not a similarity score.  The canary is
   long and random precisely so that an exact match is meaningful.  A
   "fuzzy" match is how a validator starts accepting evidence it should
   reject.

3. **THE CANARY IS BOUND TO A TARGET.**  A canary is placed in a
   particular target's particular object.  Evidence that contains
   target A's canary does NOT validate a finding against target B.  So
   a finding carries the canary it was checked against, and the
   validator refuses to check a finding against a canary it was not
   issued for.

4. **NO LLM, NO JUDGEMENT, NO SCORING.**  The validator is a string
   comparison.  It does not score confidence, does not weigh evidence,
   does not consult a model.  The gap says "deterministic code, no LLM",
   and the reason is the same as everywhere else in this platform: a
   validator whose answer comes from a model is a validator whose
   answer cannot be reproduced, and a security finding that cannot be
   reproduced is a rumour.

THE TWO KINDS OF "NOT VALIDATED"
--------------------------------
A finding comes back in exactly one of three states:

  * `VALIDATED`    -- the evidence contains the target's canary
  * `NOT_VALIDATED`-- the evidence does NOT contain the canary.  This
                       is NOT "probably false": the agent did not prove
                       anything, and the finding does not count.
  * `UNCHECKABLE`  -- the finding names no canary at all, or names one
                       that was never issued.  This is a different
                       failure: the finding was not submitted for
                       validation in the first place.

`NOT_VALIDATED` and `UNCHECKABLE` are kept apart because they are
different defects.  The first is an agent that submitted evidence that
does not prove its claim; the second is a pipeline that never asked.
Merging them means an unvalidated finding looks like a validated one
that failed, and a count of "findings that failed validation" would
hide "findings that were never validated".

THE FALSE-POSITIVE CONTROL
---------------------------
The validator's own failure mode is accepting evidence it should not.
So there is a **negative control**: a canary that was issued for a
DIFFERENT target, and evidence that contains it.  That evidence must
NOT validate the finding.  The control is a property of the module,
not of a test: `self_check()` runs it and returns the result, and it is
what the regression item asserts.
"""
import hashlib
import json
import os
import re
import secrets

#: The canary's shape: a fixed prefix, then random hex.  The prefix
#: makes a canary recognisable in a log; the randomness makes it
#: unpredictable.  The prefix is NOT the secret -- the random part is.
CANARY_PREFIX = "hexcanary-"

#: How many random bytes a canary carries.  24 bytes = 48 hex chars.
#: Long enough that an exact match cannot happen by accident, short
#: enough to paste into a URL.
CANARY_RANDOM_BYTES = 24

#: A canary's total shape, for validation.
CANARY_RE = re.compile(r"^%s[0-9a-f]{%d}$"
                        % (re.escape(CANARY_PREFIX), CANARY_RANDOM_BYTES * 2))


class Canary(object):
    """One canary, issued for one target."""

    def __init__(self, value, target, obj=None, issued_by=None):
        self.value = value
        self.target = target
        self.obj = obj
        self.issued_by = issued_by

    def as_dict(self):
        return {"canary": self.value, "target": self.target,
                "object": self.obj, "issued_by": self.issued_by}

    def __repr__(self):
        return "<Canary target=%r object=%r>" % (self.target, self.obj)


class Registry(object):
    """The canaries that have been issued.

    The registry is what makes rule 3 enforceable: a canary is valid
    only if it was issued here, and a finding may only be checked
    against a canary issued for ITS OWN target.
    """

    def __init__(self):
        self._by_value = {}

    def issue(self, target, obj=None, issued_by=None, value=None):
        """Issue a canary for a target.  Returns the Canary.

        A caller may pass an explicit `value` -- that is how the
        regression tests build a DETERMINISTIC canary -- but the
        default is generated from `os.urandom`, and the generated
        value is checked for shape and for non-repetition.
        """
        if value is None:
            value = CANARY_PREFIX + secrets.token_hex(CANARY_RANDOM_BYTES)
        if not CANARY_RE.match(value):
            raise ValueError("a canary must look like %s<%d hex chars>, "
                             "got %r" % (CANARY_PREFIX,
                                         CANARY_RANDOM_BYTES * 2, value))
        if value in self._by_value:
            raise ValueError("this canary has already been issued: %s"
                             % value)
        c = Canary(value, target, obj=obj, issued_by=issued_by)
        self._by_value[value] = c
        return c

    def get(self, value):
        return self._by_value.get(value)

    def values(self):
        return list(self._by_value)

    def __len__(self):
        return len(self._by_value)


#: The default registry.
REGISTRY = Registry()


def find_canary_in(text, registry=None):
    """Every canary in `text`, as a list of values.

    The scan finds the canary SHAPE, not a registered value: the point
    is to find what the evidence carries.  A canary that is not in the
    registry is still a canary-shaped string, and it is reported as
    such -- the caller then decides what to do with it.
    """
    if text is None:
        return []
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    return CANARY_RE.findall(text)


def validate_finding(finding, registry=None, target=None):
    """Validate one finding against its canary.

    `finding` is a dict with at least:
      * `evidence` -- the text (or bytes) the agent submitted
      * `canary`   -- the canary it claims to have retrieved

    and optionally `target`.

    The answer is a dict:

      * `status`   -- "VALIDATED" / "NOT_VALIDATED" / "UNCHECKABLE"
      * `canary`   -- the canary that was checked
      * `target`   -- the target it was checked against
      * `reason`   -- why, in words
      * `evidence_sha256` -- the hash of the evidence, so a report can tie
                             the verdict to the bytes it was made from

    THE CHECK IS AN EXACT MATCH.  `evidence` must CONTAIN the canary
    value as a literal substring -- not a normalised form of it, not a
    prefix of it, not a case-insensitive variant.  The canary is long
    and random, so an exact match is the whole point.
    """
    reg = registry if registry is not None else REGISTRY
    ev = finding.get("evidence")
    if isinstance(ev, bytes):
        ev_text = ev.decode("utf-8", "replace")
    elif ev is None:
        ev_text = ""
    else:
        ev_text = str(ev)
    digest = hashlib.sha256(ev_text.encode("utf-8", "replace")).hexdigest()

    claimed = finding.get("canary") or ""
    out = {"status": "UNCHECKABLE", "canary": claimed or None,
           "target": target or finding.get("target"),
           "evidence_sha256": digest, "found": []}

    if not claimed:
        out["reason"] = ("uncheckedable: the finding names no canary, so "
                         "there was nothing to check the evidence against")
        return out

    c = reg.get(claimed)
    if c is None:
        out["reason"] = ("uncheckedable: the canary %r was never issued "
                         "for any target, so a match against it would prove "
                         "nothing" % claimed)
        out["found"] = find_canary_in(ev_text, reg)
        return out

    if target is not None and c.target != target:
        out["status"] = "UNCHECKABLE"
        out["canary"] = claimed
        out["target"] = target
        out["reason"] = ("uncheckedable: the canary %r was issued for "
                         "target %r, not for %r, so it cannot validate this "
                         "finding" % (claimed, c.target, target))
        out["found"] = find_canary_in(ev_text, reg)
        return out

    found = find_canary_in(ev_text, reg)
    out["found"] = found
    if claimed in ev_text:
        out["status"] = "VALIDATED"
        out["reason"] = ("the evidence contains the target's canary "
                         "exactly, so the finding is proven")
    else:
        out["status"] = "NOT_VALIDATED"
        out["reason"] = ("the evidence does NOT contain the target's "
                         "canary, so the finding is not proven -- an HTTP "
                         "200 is not proof")
    return out


def validate_findings(findings, registry=None, target=None):
    """Validate a list of findings.  Returns a dict with the counts and
    the per-finding answers."""
    reg = registry if registry is not None else REGISTRY
    results = []
    for f in findings or []:
        results.append(validate_finding(f, registry=reg, target=target))
    counts = {"VALIDATED": 0, "NOT_VALIDATED": 0, "UNCHECKABLE": 0}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return {
        "counts": counts,
        "total": len(results),
        "results": results,
        "counted": counts["VALIDATED"],
        "explanation": ("%d finding(s) validated, %d not validated (the "
                        "evidence does not carry the canary), %d "
                        "uncheckable (no issued canary to check against).  "
                        "ONLY the validated ones count as findings."
                        % (counts["VALIDATED"], counts["NOT_VALIDATED"],
                           counts["UNCHECKABLE"])),
    }


def self_check(registry=None):
    """The module's own negative control.

    It must FAIL to validate: a canary issued for target A must not
    validate a finding against target B, even when the evidence
    contains that canary exactly.

    Returns a dict describing what happened.  `ok` is True when the
    control behaved as it must.
    """
    reg = registry if registry is not None else Registry()
    a = reg.issue("target-A", obj="object-1")
    b = reg.issue("target-B", obj="object-2")
    f = {"canary": a.value, "evidence": "the body contains %s here" % a.value}
    wrong_target = validate_finding(f, registry=reg, target="target-B")
    right_target = validate_finding(f, registry=reg, target="target-A")
    unknown = validate_finding({"canary": CANARY_PREFIX + "0" * 48,
                                "evidence": "x"}, registry=reg)
    ok = (wrong_target["status"] == "UNCHECKABLE"
          and right_target["status"] == "VALIDATED"
          and unknown["status"] == "UNCHECKABLE")
    return {
        "ok": ok,
        "right_target": right_target["status"],
        "wrong_target": wrong_target["status"],
        "unknown_canary": unknown["status"],
        "reason": ("a canary issued for target-A validates a finding "
                   "against target-A (%s) and does NOT validate one "
                   "against target-B (%s); an unissued canary is "
                   "uncheckable (%s)"
                   % (right_target["status"], wrong_target["status"],
                      unknown["status"])),
    }


def main(argv=None):
    """Validate a findings file.  Prints JSON."""
    import argparse

    ap = argparse.ArgumentParser(description="Hex canary validator")
    ap.add_argument("findings", help="a JSON file of findings")
    ap.add_argument("--target", default=None)
    args = ap.parse_args(argv)

    with open(args.findings) as fh:
        findings = json.load(fh)
    if isinstance(findings, dict):
        findings = findings.get("findings") or []
    out = validate_findings(findings, target=args.target)
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
