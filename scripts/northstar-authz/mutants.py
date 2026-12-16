#!/usr/bin/env python3
"""Mutant testing for the ``northstar-authz`` crate.

The brief requires that at least ten planted semantic mutants are killed,
and the repository's own discipline (see
``docs/design/mutant-evidence-closure.md``) is that a mutant killed for
the WRONG reason does not count: a mutation that only makes the code
raise is caught by a test that checks "it raised", and that test would
have caught ANY mutation.  So every mutant here carries a **probe**: a
statement of the ONE property it breaks, and the harness checks that the
differential test fails for THAT reason -- the vector the mutation breaks
is named, and the failure must mention it.

The mutants are applied by patching the crate's source text, running
``cargo test``, and then restoring the source.  A mutant SURVIVES when
``cargo test`` still passes; it is KILLED when ``cargo test`` fails, and
the kill is ACCEPTED only when the failure names the probe's vector.

The patch is a literal text substitution, so a mutant is visible in the
diff and cannot be applied by accident to a different place.

Usage::

    python3 tools/mutants.py                # run every mutant
    python3 tools/mutants.py --list         # list them
    python3 tools/mutants.py --only <name>  # run one
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

#: The crate this harness mutates, and the repository root.  The script
#: lives in ``scripts/northstar-authz/``, two directories below the root.
REPO = Path(__file__).resolve().parents[2]
CRATE = REPO / "crates" / "northstar-authz"


@dataclass
class Mutant:
    """One planted semantic change."""

    name: str
    file: str
    old: str
    new: str
    #: The property the mutation breaks, stated so a reader can check it.
    probe: str
    #: The vector id whose divergence proves the kill.
    witness: str
    #: What the mutant is testing.
    rationale: str = field(default="")

    def apply(self, source: Path) -> None:
        text = source.read_text(encoding="utf-8")
        if text.count(self.old) != 1:
            raise SystemExit(
                "the mutant %s does not apply cleanly: the anchor appears %d "
                "times in %s"
                % (self.name, text.count(self.old), self.file)
            )
        source.write_text(text.replace(self.old, self.new), encoding="utf-8")

    def revert(self, source: Path) -> None:
        text = source.read_text(encoding="utf-8")
        source.write_text(text.replace(self.new, self.old), encoding="utf-8")


MUTANTS: list[Mutant] = [
    Mutant(
        name="id-uses-rust-whitespace",
        file="src/pyvalue.rs",
        old=".any(|c| is_python_space(c) || c == '/' || c == '\\\\')",
        new=".any(|c| c.is_whitespace() || c == '/' || c == '\\\\')",
        probe=(
            "the id rule must reject U+001C..U+001F, which CPython counts as "
            "whitespace and Rust's char::is_whitespace does not"
        ),
        witness="id.separator-control",
        rationale=(
            "the whitespace set is 29 code points in CPython and 25 in Rust; "
            "a port that used Rust's set accepts an id CPython refuses"
        ),
    ),
    Mutant(
        name="id-length-counts-bytes",
        file="src/pyvalue.rs",
        old="if text.chars().count() > MAX_ID_CHARS {",
        new="if text.len() > MAX_ID_CHARS {",
        probe=(
            "the id length limit counts CODE POINTS, so 128 four-byte "
            "characters are an acceptable id"
        ),
        witness="id.max-length-emoji",
        rationale=(
            "Python's len() counts characters; Rust's str::len() counts bytes"
        ),
    ),
    Mutant(
        name="bool-is-an-int",
        file="src/pyvalue.rs",
        old="""        match self {
            PyValue::Int(value) => Some(*value),
            _ => None,
        }
    }""",
        new="""        match self {
            PyValue::Int(value) => Some(*value),
            PyValue::Bool(value) => Some(*value as i64),
            _ => None,
        }
    }""",
        probe=(
            "a bool expiry is NOT an integer: the contract's validators say "
            "`isinstance(x, int) and not isinstance(x, bool)`"
        ),
        witness="authorization.expires-at-bool",
        rationale=(
            "isinstance(True, int) is true in Python, so a port that folds "
            "bool into int accepts what the Python side refuses"
        ),
    ),
    Mutant(
        name="b64-rejects-trailing-bits",
        file="src/b64.rs",
        old=".with_decode_allow_trailing_bits(true)",
        new=".with_decode_allow_trailing_bits(false)",
        probe=(
            "CPython's b64decode(validate=True) ACCEPTS non-zero trailing "
            "bits, so a segment whose last symbol has set discarded bits "
            "must decode"
        ),
        witness="b64-decode.non-zero-trailing-bits-two-bytes",
        rationale=(
            "the base64 crate rejects such a segment by default; the "
            "Python side does not"
        ),
    ),
    Mutant(
        name="b64-padding-counts-bytes",
        file="src/b64.rs",
        old="if value.chars().count() % 4 == 1 {",
        new="if value.len() % 4 == 1 {",
        probe=(
            "the padding check counts CHARACTERS, so a one-character "
            "non-ASCII segment takes the padding branch"
        ),
        witness="b64-decode.non-ascii-one-char",
        rationale=(
            "Python's len() on a str counts code points; Rust's str::len() "
            "counts bytes"
        ),
    ),
    Mutant(
        name="b64-uses-rust-alnum",
        file="src/b64.rs",
        old=".all(|c| is_python_alnum(c) || c == '-' || c == '_')",
        new=".all(|c| c.is_alphanumeric() || c == '-' || c == '_')",
        probe=(
            "the charset gate must use CPython's isalnum(), so a segment "
            "holding an Other_Alphabetic mark is refused"
        ),
        witness="b64-decode.other-alphabetic",
        rationale=(
            "Rust's char::is_alphanumeric accepts 6167 code points CPython "
            "does not count as alphanumeric"
        ),
    ),
    Mutant(
        name="b64-gate-order-swapped",
        file="src/b64.rs",
        old="""    if !value
        .chars()
        .all(|c| is_python_alnum(c) || c == '-' || c == '_')
    {
        return Err(B64Error::Segment);
    }
    // CPython's `len()` on a `str` counts code points.
    if value.chars().count() % 4 == 1 {
        return Err(B64Error::Padding);
    }""",
        new="""    // CPython's `len()` on a `str` counts code points.
    if value.chars().count() % 4 == 1 {
        return Err(B64Error::Padding);
    }
    if !value
        .chars()
        .all(|c| is_python_alnum(c) || c == '-' || c == '_')
    {
        return Err(B64Error::Segment);
    }""",
        probe=(
            "the charset gate runs BEFORE the padding check, so a segment "
            "that is both one character long and outside the alphabet "
            "produces the SEGMENT error"
        ),
        witness="b64-decode.one-char-not-in-the-alphabet",
        rationale=(
            "swapping the two checks swaps two error messages, and the "
            "harness compares the messages"
        ),
    ),
    Mutant(
        name="b64-drops-the-ascii-refusal",
        file="src/b64.rs",
        old="""    if !value.is_ascii() {
        return Err(B64Error::Segment);
    }
    STRICT.decode(value).map_err(|_| B64Error::Segment)""",
        new="""    let mut owned = value.to_string();
    owned.retain(|c| c.is_ascii());
    STRICT.decode(&owned).map_err(|_| B64Error::Segment)""",
        probe=(
            "a non-ASCII segment that passes the charset gate must still "
            "fail at the decoder, because CPython ASCII-encodes the padded "
            "text"
        ),
        witness="b64-decode.non-ascii-two-chars",
        rationale=(
            "the failure is at the decoder, not at the charset gate, and "
            "the two produce different messages"
        ),
    ),
    Mutant(
        name="canonical-json-escapes-del",
        file="src/json.rs",
        old="            c if (c as u32) < 0x20 => {",
        new="            c if (c as u32) < 0x20 || c as u32 == 0x7f => {",
        probe=(
            "CPython's ensure_ascii=False leaves U+007F (DEL) RAW, so the "
            "canonical form carries it unescaped"
        ),
        witness="canonical.del",
        rationale=(
            "serde_json escapes DEL, which is one reason the crate has its "
            "own canonical writer"
        ),
    ),
    Mutant(
        name="canonical-json-escapes-non-ascii",
        file="src/json.rs",
        old="""            c => out.push(c),
        }
    }
    out.push('"');
}""",
        new="""            c if (c as u32) < 0x80 => out.push(c),
            c => {
                let _ = write!(out, "\\\\u{:04x}", c as u32);
            }
        }
    }
    out.push('"');
}""",
        probe=(
            "CPython's ensure_ascii=False emits non-ASCII characters RAW as "
            "UTF-8, so the canonical form carries an accented letter "
            "unescaped"
        ),
        witness="canonical.non-ascii-value-and-key",
        rationale=(
            "the canonical form is what gets SIGNED, so an escaped form "
            "would produce a different signature for every token"
        ),
    ),
    Mutant(
        name="authorization-allows-a-wildcard-capability",
        file="src/authz.rs",
        old="""        if text == "*" {
            errors.push("wildcard capabilities are not permitted".to_string());
        }""",
        new="""        if false {
            errors.push("wildcard capabilities are not permitted".to_string());
        }""",
        probe=(
            "an authorization document may not carry the wildcard "
            "capability"
        ),
        witness="authorization.capability-wildcard",
        rationale=(
            "the wildcard capability is refused in the authorization "
            "document and in the policy, but NOT in a run request's "
            "requested_capabilities -- three lists, three rules"
        ),
    ),
    Mutant(
        name="authorization-allows-a-wildcard-actor",
        file="src/authz.rs",
        old="""    let text = value.as_str().unwrap_or_default();
    if text == "*" {
        return Err(format!("wildcard {} is not permitted", label));
    }""",
        new="""    let text = value.as_str().unwrap_or_default();
    if false {
        return Err(format!("wildcard {} is not permitted", label));
    }""",
        probe=(
            "a wildcard actor id is refused, and the message names the "
            "field"
        ),
        witness="policy.actor-wildcard",
        rationale=(
            "the wildcard is the difference between an explicit allowlist "
            "and a policy that grants everything"
        ),
    ),
    Mutant(
        name="authorization-duplicate-capability-not-seen",
        file="src/authz.rs",
        old="""        if seen.contains(&text) {
            errors.push(format!("duplicate capability: {}", text));
        }""",
        new="""        if false {
            errors.push(format!("duplicate capability: {}", text));
        }""",
        probe="an authorization document may not carry a duplicate capability",
        witness="authorization.capability-duplicate",
        rationale=(
            "a duplicate capability in a signed grant is a document whose "
            "meaning depends on how a reader counts"
        ),
    ),
    Mutant(
        name="authorization-expiry-accepts-zero",
        file="src/authz.rs",
        old="""            if expires_at <= 0 {
                errors.push("expires_at must be positive".to_string());
            }
        }
    }

    if errors.is_empty() {
        Validation::ok()
    } else {
        Validation::failed(errors)
    }
}

/// Validate a binding document""",
        new="""            if expires_at < 0 {
                errors.push("expires_at must be positive".to_string());
            }
        }
    }

    if errors.is_empty() {
        Validation::ok()
    } else {
        Validation::failed(errors)
    }
}

/// Validate a binding document""",
        probe="an expiry of zero is not positive and must be refused",
        witness="authorization.expires-at-zero",
        rationale=(
            "a zero expiry would be a grant that is already expired at the "
            "moment it is signed"
        ),
    ),
    Mutant(
        name="authorization-signs-the-decoded-bytes",
        file="src/authz.rs",
        old="""    let payload = b64::encode(&canonical_json(authorization)?);
    let signature = b64::encode(&sign_segment(secret, &payload));""",
        new="""    let payload = b64::encode(&canonical_json(authorization)?);
    // Sign the DECODED bytes instead of the segment: the mutation must
    // COMPILE, or the crate fails to build and the kill is a build
    // error rather than a semantic disagreement.
    let decoded = b64::decode(&payload).unwrap_or_default();
    let signature = b64::encode(&hmac_sha256(secret, &decoded));""",
        probe=(
            "the HMAC covers the base64 SEGMENT, so the signature is a "
            "function of the segment's characters and not of the decoded "
            "bytes"
        ),
        witness="sign-authorization.0",
        rationale=(
            "signing the decoded payload produces a different signature "
            "for every token, and the two sides would not verify each "
            "other's grants"
        ),
    ),
    Mutant(
        name="authorization-verify-trusts-the-length-only",
        file="src/authz.rs",
        old="""    if supplied_signature.len() != 32 || !constant_time_eq(&supplied_signature, &expected_signature) {
        return TokenValidation::failed(vec!["authorization signature is invalid".to_string()]);
    }""",
        new="""    if supplied_signature.len() != 32 {
        return TokenValidation::failed(vec!["authorization signature is invalid".to_string()]);
    }""",
        probe=(
            "a signature of the right LENGTH but the wrong bytes must be "
            "refused"
        ),
        witness="verify-authorization.wrong-secret",
        rationale=(
            "the length check alone accepts any 32-byte signature, which "
            "would make the HMAC decorative"
        ),
    ),
    Mutant(
        name="authorization-allows-an-unlisted-actor",
        file="src/authz.rs",
        old="""    let allowed = match policy.capabilities_for(actor_id) {
        Some(allowed) => allowed,
        None => return Err("actor is not authorized by host policy".to_string()),
    };""",
        new="""    let allowed: &[String] = policy
        .capabilities_for(actor_id)
        .unwrap_or(&[]);""",
        probe=(
            "an actor the policy does not list is refused, even when it "
            "asks for no capability"
        ),
        witness="authorize.the-actor-is-not-listed",
        rationale=(
            "the policy is an ALLOWLIST; an actor that is absent is denied, "
            "not defaulted"
        ),
    ),
    Mutant(
        name="authorization-allows-an-unlisted-capability",
        file="src/authz.rs",
        old="""    if !requested_set.iter().all(|capability| allowed.contains(capability)) {
        return Err("requested capability is not authorized".to_string());
    }""",
        new="""    if false {
        return Err("requested capability is not authorized".to_string());
    }""",
        probe=(
            "a requested capability the policy does not allow is refused"
        ),
        witness="authorize.the-capability-is-not-allowed",
        rationale=(
            "the whole boundary is this check: the intersection of the "
            "requested capabilities with the policy's"
        ),
    ),
    Mutant(
        name="authorization-ignores-the-ttl",
        file="src/authz.rs",
        old="""    if grant_ttl_seconds <= 0 {
        return Err("grant_ttl_seconds must be positive".to_string());
    }""",
        new="""    if grant_ttl_seconds < 0 {
        return Err("grant_ttl_seconds must be positive".to_string());
    }""",
        probe="a TTL of zero is refused before anything else is checked",
        witness="authorize.the-ttl-is-zero",
        rationale=(
            "a zero TTL would make the grant expire the instant it is "
            "issued"
        ),
    ),
    Mutant(
        name="authorization-ignores-the-binding-match",
        file="src/authz.rs",
        old="""        if from_binding != from_run {
            return Err(format!("binding does not match run {}", field));
        }""",
        new="""        if false {
            return Err(format!("binding does not match run {}", field));
        }""",
        probe=(
            "a binding that does not match the run's run id is refused"
        ),
        witness="authorize.the-run-id-does-not-match",
        rationale=(
            "the binding is what authenticates the run; a run that carries "
            "a binding for a DIFFERENT run is a confused deputy"
        ),
    ),
    Mutant(
        name="run-request-accepts-a-bool-timeout",
        file="src/authz.rs",
        old="""    match value.get("timeout_ms").and_then(PyValue::as_int) {
        Some(timeout) => {""",
        new="""    match value.get("timeout_ms").and_then(|v| match v {
        PyValue::Bool(inner) => Some(*inner as i64),
        other => other.as_int(),
    }) {
        Some(timeout) => {""",
        probe="a bool timeout is not an integer and must be refused",
        witness="request.timeout-bool",
        rationale=(
            "isinstance(True, int) is true in Python, so the port has to "
            "exclude the bool case explicitly"
        ),
    ),
    Mutant(
        name="run-request-allows-a-wildcard-task-kind",
        file="src/authz.rs",
        old="""    let task_kind = value.get("task_kind").and_then(PyValue::as_str);
    if !task_kind.map(|k| TASK_KINDS.contains(&k)).unwrap_or(false) {
        errors.push("task_kind is not permitted".to_string());
    }""",
        new="""    let task_kind = value.get("task_kind").and_then(PyValue::as_str);
    if !task_kind.map(|k| TASK_KINDS.contains(&k) || k == "*").unwrap_or(false) {
        errors.push("task_kind is not permitted".to_string());
    }""",
        probe="a task kind outside the four permitted ones is refused",
        witness="request.wildcard-task-kind",
        rationale=(
            "the task kind decides what the runtime does, so an unknown "
            "kind is refused rather than defaulted"
        ),
    ),
    Mutant(
        name="run-request-allows-an-empty-prompt",
        file="src/authz.rs",
        old="""        Some(PyValue::Str(text)) if !python_strip(text).is_empty() => {""",
        new="""        Some(PyValue::Str(text)) if !text.is_empty() => {""",
        probe=(
            "a prompt of only whitespace is refused, and the whitespace "
            "set is CPython's"
        ),
        witness="request.whitespace-prompt",
        rationale=(
            "Rust's trim() and CPython's str.strip() remove different "
            "characters, so a prompt of U+001C is empty to one and not to "
            "the other"
        ),
    ),
    Mutant(
        name="host-policy-allows-a-duplicate-capability",
        file="src/authz.rs",
        old="""                if seen.iter().any(|s| s == text) {
                    return Err(format!("duplicate policy capability: {}", text));
                }""",
        new="""                if false {
                    return Err(format!("duplicate policy capability: {}", text));
                }""",
        probe="a policy may not list the same capability twice for one actor",
        witness="policy.capability-duplicate",
        rationale=(
            "a policy that lists a capability twice is a document whose "
            "meaning depends on how a reader counts"
        ),
    ),
    Mutant(
        name="host-policy-allows-an-oversized-capability",
        file="src/authz.rs",
        old="""                if text.chars().count() > MAX_CAPABILITY_CHARS {
                    return Err("capability is too long".to_string());
                }""",
        new="""                if text.chars().count() > MAX_CAPABILITY_CHARS + 1 {
                    return Err("capability is too long".to_string());
                }""",
        probe="a capability longer than 64 characters is refused",
        witness="policy.capability-too-long",
        rationale=(
            "the capability names are bounded so a policy document cannot "
            "carry an unbounded string"
        ),
    ),
    Mutant(
        name="host-policy-accepts-a-string-capability-list",
        file="src/authz.rs",
        old="""                PyValue::Str(_) => {
                    return Err("actor capabilities must be an iterable of names".to_string())
                }""",
        new="""                PyValue::Str(_) => {
                    return Err("actor capabilities must be iterable".to_string())
                }""",
        probe=(
            "a string is refused with 'an iterable of names', because "
            "iterating a string would yield characters"
        ),
        witness="policy.capabilities-a-string",
        rationale=(
            "the two capability-list errors name two different mistakes, "
            "and the harness compares the messages"
        ),
    ),
]


def cargo_test() -> tuple[bool, str]:
    """Run the DIFFERENTIAL test and report whether it passed.

    Only the differential harness runs.  The crate's unit tests have
    their own anchors -- a unit test that asserts "this is rejected"
    would kill a mutant for a reason the differential harness does not
    share -- and a kill has to be attributable to the harness the brief
    names.  The unit tests are run separately, once, against the
    unmutated crate.
    """
    result = subprocess.run(
        ["cargo", "test", "--quiet", "--offline", "--test", "differential"],
        cwd=CRATE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return result.returncode == 0, result.stdout


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--only")
    args = parser.parse_args()

    if args.list:
        for mutant in MUTANTS:
            print("%-52s %s" % (mutant.name, mutant.probe))
        return 0

    selected = MUTANTS
    if args.only:
        selected = [m for m in MUTANTS if m.name == args.only]
        if not selected:
            print("no mutant named %s" % args.only, file=sys.stderr)
            return 2

    # The unmutated crate must pass first: a mutant that is "killed" by a
    # baseline failure is killed for the wrong reason.
    passed, output = cargo_test()
    if not passed:
        print("the baseline does not pass, so no kill would mean anything:")
        print(output[-4000:])
        return 1
    print("baseline: the unmutated crate passes")

    survived = []
    wrong_reason = []
    killed = []
    for mutant in selected:
        source = CRATE / mutant.file
        original = source.read_text(encoding="utf-8")
        try:
            mutant.apply(source)
            passed, output = cargo_test()
        finally:
            source.write_text(original, encoding="utf-8")

        if passed:
            survived.append(mutant)
            print("SURVIVED  %s" % mutant.name)
            continue

        if mutant.witness in output:
            killed.append(mutant)
            print(
                "killed    %-48s by %s" % (mutant.name, mutant.witness)
            )
        else:
            wrong_reason.append(mutant)
            print("KILLED FOR THE WRONG REASON  %s" % mutant.name)
            print(output[-2000:])

    # The crate must be back to its unmutated state.
    passed, _ = cargo_test()
    if not passed:
        print("the crate does not pass after the mutants were reverted")
        return 1

    print()
    print("mutants: %d" % len(selected))
    print("killed for the right reason: %d" % len(killed))
    print("killed for the wrong reason: %d" % len(wrong_reason))
    print("survived: %d" % len(survived))
    for mutant in survived:
        print("  SURVIVED %s -- %s" % (mutant.name, mutant.probe))
    for mutant in wrong_reason:
        print("  WRONG REASON %s -- %s" % (mutant.name, mutant.probe))

    if survived or wrong_reason:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
