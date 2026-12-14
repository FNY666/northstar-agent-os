"""G4 -- the capture point must be derived from the BINARY, not guessed.

MEASURED: the guest's JCE provider is `AndroidOpenSSL` (Conscrypt); its
native half is `/system/lib/libjavacrypto.so`, which is dlopen'd lazily
and calls the EVP layer through its PLT.  Reading that library offline
gives the capture point exactly:

    0003fbac  R_386_JUMP_SLOT  EVP_CipherInit_ex
    0003fbb0  R_386_JUMP_SLOT  EVP_CipherUpdate
    0003fbb4  R_386_JUMP_SLOT  EVP_CipherFinal_ex

and the provider's own log strings give the argument order:

    EVP_CipherInit_ex(%p, %p, %p, %p, %d)   -> (ctx, type, impl, key, iv)
    EVP_CipherUpdate(%p, %p, %d, %p, %d)    -> (ctx, out, outlen, in, inlen)
    EVP_CipherFinal_ex(%p, %p, %d)          -> (ctx, out, outlen)

So the KEY is argument 3 of EVP_CipherInit_ex (16 bytes for AES-128), and
the PLAINTEXT is the output buffer of EVP_CipherUpdate (arg 1) and
EVP_CipherFinal_ex (arg 1), with the lengths in argument 2.

This item checks two things, without needing a guest:

  * the analyzer still produces that answer from the library, and
  * the AGENT hooks exactly those symbols, with those argument indices.

The analyzer is skipped (with a reason) when the library is not on the
host -- never a silent pass.
"""
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import have, need, run, sample, work

U = sample("round4", "uncrackable")
ANALYZER = os.path.join(U, "analyze_provider.py")
AGENT = os.path.join(U, "agent_l1.js")
# the provider library, vendored from the API-28 guest so this item never
# needs a live guest (sha256 065b3ee1099fa8462ab64e4764825c9564477341c7835021b05dd551ca93547d)
LOCAL_LIB = os.path.join(U, "artifacts", "libjavacrypto.so")

# what the binary says, measured
EXPECTED_RELOCS = ["EVP_CipherInit_ex", "EVP_CipherUpdate",
                   "EVP_CipherFinal_ex"]
EXPECTED_CAPTURE = {
    "key": ("EVP_CipherInit_ex", 3),
    "plaintext_chunk_1": ("EVP_CipherUpdate", 1),
    "plaintext_chunk_2": ("EVP_CipherFinal_ex", 1),
}


def register(item):
    item("g4.provider.capture.point", "G4 dynamic analysis",
         "the crypto capture point is read out of the provider's binary, "
         "not guessed",
         capture_point)
    item("g4.provider.agent.matches", "G4 dynamic analysis",
         "the agent hooks exactly the symbols and argument indices the "
         "provider's binary says",
         agent_matches)


def _analyse():
    if not have(ANALYZER):
        return None, "missing %s" % ANALYZER
    if not os.path.exists(LOCAL_LIB):
        return None, ("missing %s -- the analyzer pulls it from the guest "
                      "with adb, and the guest may be unavailable"
                      % LOCAL_LIB)
    rc, out = run([sys.executable, ANALYZER, "--local", LOCAL_LIB, "--json"],
                  timeout=1800)
    if rc != 0:
        return None, "the analyzer failed (rc=%d): %s" % (rc, out[-1500:])
    try:
        return json.loads(out), None
    except ValueError as e:
        return None, "the analyzer did not produce JSON: %s" % e

def capture_point():
    res, why = _analyse()
    if res is None:
        return False, why
    lines = ["analyzer: %s" % ANALYZER,
             "relocations: %s" % sorted(res.get("relocations", {}))]
    problems = []
    relocs = set(res.get("relocations", {}))
    for fn in EXPECTED_RELOCS:
        if fn not in relocs:
            problems.append("the provider does not call %s through its PLT"
                            % fn)
    if not res.get("call_sites"):
        problems.append("no call sites were found")
    # the argument order must be evidenced by the provider's own strings
    strings = " ".join(res.get("provider_strings", []))
    lines.append("provider strings: %d" % len(res.get("provider_strings", [])))
    for needle in ("EVP_CipherInit_ex(%p, %p, %p, %p, %d)",
                   "EVP_CipherUpdate(%p, %p, %d, %p, %d)",
                   "EVP_CipherFinal_ex(%p, %p, %d)"):
        if needle not in strings:
            problems.append("the provider does not log %r, so the argument "
                            "order is not evidenced" % needle)
    # the capture point the analyzer derived
    cp = res.get("capture_point", {})
    for what, (symbol, arg) in EXPECTED_CAPTURE.items():
        spec = cp.get(what)
        if not spec:
            problems.append("no capture point for %s" % what)
            continue
        if spec.get("symbol") != symbol:
            problems.append("%s uses %s, expected %s"
                            % (what, spec.get("symbol"), symbol))
        got = spec.get("arg_index", spec.get("out_arg_index"))
        if got != arg:
            problems.append("%s reads argument %s, expected %s"
                            % (what, got, arg))
        lines.append("%-20s %s arg=%s" % (what, symbol, got))
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def _branch_body(code, kind):
    """Extract the body of an `else if (kind === 'X') { ... }` branch.

    MEASURED (2026-12-04): a non-greedy regex stopped at the FIRST
    closing brace, which is a NESTED one -- so the check saw only the
    first statement of the branch and reported a missing argument.  The
    extraction has to be BRACE-AWARE.
    """
    m = re.search(r"kind === '%s'" % re.escape(kind), code)
    if not m:
        return None
    i = code.find("{", m.end())
    if i < 0:
        return None
    depth = 0
    for j in range(i, len(code)):
        c = code[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return code[i + 1:j]
    return None


def agent_matches():
    res, why = _analyse()
    if res is None:
        return False, why
    if not have(AGENT):
        return False, "missing %s" % AGENT
    js = open(AGENT).read()
    code = re.sub(r"/\*.*?\*/", "", js, flags=re.S)
    code = re.sub(r"(?m)//.*$", "", code)
    lines = []
    problems = []
    for fn in EXPECTED_RELOCS:
        if fn not in code:
            problems.append("the agent does not hook %s" % fn)
    # the key must be read from argument 3 of the init call
    #
    # MEASURED (2026-12-04): the candidate logic moved into the SHARED
    # layer (`keyCandidates()`), because it was inline in the hook where
    # the host-side layer test could not reach it -- and the teeth check
    # caught that gap.
    m = re.search(r"kind === 'init'(.*?)\n\s*} else if", code, re.S)
    if not m:
        problems.append("the agent has no 'init' hook body")
    else:
        body = m.group(1)
        if "keyCandidates" not in body:
            problems.append("the init hook does not use keyCandidates() -- "
                            "the key positions (arg 3 for OpenSSL, arg 2 "
                            "for BoringSSL) are chosen in the shared layer")
        else:
            lines.append("the init hook uses keyCandidates() (arg 3 for "
                         "OpenSSL, arg 2 for BoringSSL)")
    # MEASURED: the OUTPUT is written BY THE CALLED FUNCTION, so the
    # buffer and the length are STASHED on entry and READ on leave.  A
    # case that requires them to be read in the enter body is requiring
    # the stale-read bug.
    for kind in ("update", "final"):
        body = _branch_body(code, kind)
        if body is None:
            problems.append("the agent has no '%s' hook body" % kind)
            continue
        if not re.search(r"args\[1\]", body):
            problems.append("the %s hook does not take args[1] (the output "
                            "buffer)" % kind)
        else:
            lines.append("the %s hook takes args[1] (the output buffer)"
                         % kind)
        if not re.search(r"args\[2\]", body):
            problems.append("the %s hook does not take args[2] (the length "
                            "pointer)" % kind)
        else:
            lines.append("the %s hook takes args[2] (the length pointer)"
                         % kind)
    # and the reads must happen on LEAVE
    if "onLeave" not in code:
        problems.append("the agent has no onLeave -- an OUTPUT is written "
                        "BY THE CALLED FUNCTION, so reading it on entry "
                        "reads a stale buffer (MEASURED)")
    else:
        m = re.search(r"onLeave\s*\([^)]*\)\s*\{(.*?)\n\s*\}", code, re.S)
        if not m:
            problems.append("the onLeave body could not be found")
        else:
            lbody = m.group(1)
            if "readOutLen" not in lbody:
                problems.append("the onLeave body does not read the output "
                                "LENGTH -- the plaintext is never read")
            else:
                lines.append("the onLeave body reads the output length")
            if "readBytes" not in lbody:
                problems.append("the onLeave body does not read the output "
                                "BUFFER -- the plaintext is never read")
            else:
                lines.append("the onLeave body reads the output buffer")
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)
