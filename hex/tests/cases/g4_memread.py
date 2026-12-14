"""G4 -- the memory-read layer of the capture agents.

THE PROBLEM THIS CASE EXISTS FOR
--------------------------------
MEASURED (2026-12-04): FOUR separate bugs in the UnCrackable L1 capture
agent were all in ONE layer -- the code that reads a hooked function's
arguments out of its frame:

  1. a VALUE argument was bounds-checked as if it were a POINTER
     (`isReadable(args[3], 4)` on an integer), so the check always
     failed and the value was always lost;
  2. `readOutLen` dereferenced the length pointer TWICE -- it read the
     pointer and then treated the resulting integer as another pointer
     -- so it always returned 0, and the EVP update/final path (the
     MAIN path) could never read a plaintext byte;
  3. the OUTPUT buffer was read in `onEnter`, i.e. BEFORE the called
     function had written it;
  4. a SHORT read was accepted as a key, because the plausibility test
     on an EMPTY string passes.

Every one of them cost a full guest round-trip -- and a guest round
trip on this TCG emulator is TWELVE MINUTES of ART start-up.  Four
bugs x 12 minutes is most of a day spent waiting to be told what a
`node -e` can be told in a millisecond.

THE FIX
-------
The layer is now tested ON THE HOST, against a mock of Frida's pointer
API, and the mock makes an unmapped read THROW the way a real SIGSEGV
does -- except catchable.

AND THE TEST IS PROVEN TO HAVE TEETH
------------------------------------
A test that passes on the fixed code and also passes on the broken code
proves nothing.  So this case REVERTS each of the four measured bugs,
one at a time, in a COPY of the agent, and requires the layer test to
FAIL on each reverted copy.

That teeth check has already earned its keep: it found that the first
version of the layer test did NOT cover bug 3 (the key-length branch
was inline in the hook, out of the test's reach) and did NOT cover
bug 4 (the test defined its own copy of the plausibility rule instead
of calling the agent's).  Both were fixed by moving the logic INTO the
tested layer.
"""
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import need, run, sample

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
UNCRACKABLE = os.path.join(BASE, "work", "samples", "round4", "uncrackable")
DIVA_G4 = os.path.join(BASE, "work", "samples", "round4", "diva", "g4")
AGENT = os.path.join(UNCRACKABLE, "agent_l1.js")
MODULE = os.path.join(UNCRACKABLE, "g4_memread.js")
LAYER_TEST = os.path.join(UNCRACKABLE, "test_memread_layer.js")
BUILDER = os.path.join(UNCRACKABLE, "build_agent.py")
TEETH = os.path.join(HERE, "g4_memread_layer.py")

# the agents that must share the one layer
AGENTS = [
    (os.path.join(UNCRACKABLE, "agent_l1.js"), "the L1 agent"),
    (os.path.join(DIVA_G4, "agent_diva.js"), "the DIVA agent"),
]


def register(item):
    item("g4.memread.layer.is.tested.on.the.host",
         "G4 dynamic analysis",
         "the agents' memory-read layer is tested on the HOST, against a "
         "mock that makes an unmapped read throw (a guest round trip is "
         "12 minutes; this is milliseconds)",
         layer_is_tested)
    item("g4.memread.test.has.teeth",
         "G4 dynamic analysis",
         "reverting any of the four measured memory-read bugs makes the "
         "layer test FAIL -- a test that passes on broken code proves "
         "nothing",
         test_has_teeth)
    item("g4.memread.layer.is.shared.not.duplicated",
         "G4 dynamic analysis",
         "the memory-read layer is ONE shared module, assembled into "
         "whichever agent needs it (the same bug was found in two agents "
         "because the layer was duplicated)",
         layer_is_shared)
    item("g4.memread.agents.assemble.and.parse",
         "G4 dynamic analysis",
         "each agent ASSEMBLES with the shared layer and the assembled "
         "script parses (an un-assembled agent would have undefined read "
         "helpers on the guest, which looks like 'the hooks never fired')",
         agents_assemble)


def _node():
    return shutil.which("node") or shutil.which("nodejs")


# --------------------------------------------------------------------------
def layer_is_tested():
    skip = need(MODULE, LAYER_TEST)
    if skip:
        return skip
    node = _node()
    if not node:
        return "missing: node"
    rc, out = run([node, LAYER_TEST, MODULE], timeout=180)
    lines = ["$ node test_memread_layer.js g4_memread.js", out.strip()]
    if rc != 0:
        return False, "\n".join(lines)
    # the layer test must actually cover the four rules
    src = open(LAYER_TEST, errors="replace").read()
    for needle, what in (
            ("readValueArg", "a VALUE argument read without an "
                              "address check"),
            ("readOutLen", "the length read at the pointer, once"),
            ("onLeave", "the OUTPUT read after the call"),
            ("isPlausibleKey", "the empty-read plausibility rule")):
        if needle not in src:
            return False, ("the layer test does not cover %s" % what)
    return True, "\n".join(lines)


# --------------------------------------------------------------------------
def test_has_teeth():
    skip = need(AGENT, LAYER_TEST, TEETH)
    if skip:
        return skip
    node = _node()
    if not node:
        return "missing: node"
    rc, out = run([sys.executable, TEETH], timeout=600)
    lines = ["$ python3 g4_memread_layer.py", out.strip()]
    if rc != 0:
        return False, "\n".join(lines)
    # every reversion must have been exercised
    reverted = out.count("makes the test fail, as it must")
    if reverted < 4:
        return False, ("only %d of the 4 measured bugs were checked for "
                       "teeth:\n%s" % (reverted, out))
    lines.append("all 4 measured bugs were reverted and each made the "
                 "test fail")
    return True, "\n".join(lines)


# --------------------------------------------------------------------------
def layer_is_shared():
    skip = need(MODULE, BUILDER)
    if skip:
        return skip
    lines = []
    ok = True
    for agent_path, what in AGENTS:
        skip = need(agent_path)
        if skip:
            return skip
        src = open(agent_path, errors="replace").read()
        # the agent must NOT carry its own copy of the layer
        dupes = [fn for fn in ("isReadable", "readBytes", "readOutLen",
                                "readValueArg", "readCString")
                 if ("function %s(" % fn) in src]
        if dupes:
            ok = False
            lines.append("%s carries its OWN copy of %s -- the layer is "
                         "duplicated again, and the same bug will be fixed "
                         "in one place and missed in the other"
                         % (what, dupes))
        else:
            lines.append("%s carries no copy of the layer" % what)
        # and it must have the insertion marker
        if "__G4_MEMREAD_INSERT__" not in src:
            ok = False
            lines.append("%s has no insertion marker -- it cannot be "
                         "assembled with the shared layer" % what)
    # the shared module must define the layer ONCE
    mod = open(MODULE, errors="replace").read()
    for fn in ("isReadable", "readBytes", "readOutLen", "readValueArg",
               "readCString", "keyCandidates", "isPlausibleKey"):
        n = mod.count("function %s(" % fn)
        if n != 1:
            ok = False
            lines.append("%s is defined %d times in the shared module, "
                         "expected exactly 1" % (fn, n))
    if ok:
        lines.append("the shared module defines the layer exactly once")
    return ok, "\n".join(lines)


# --------------------------------------------------------------------------
def agents_assemble():
    skip = need(MODULE, BUILDER)
    if skip:
        return skip
    node = _node()
    if not node:
        return "missing: node"
    lines = []
    ok = True
    for agent_path, what in AGENTS:
        skip = need(agent_path)
        if skip:
            return skip
        out_path = agent_path.replace(".js", ".assembled.js")
        rc, out = run([sys.executable, BUILDER,
                       "--agent", agent_path,
                       "--module", MODULE,
                       "--out", out_path], timeout=180)
        lines.append("$ python3 build_agent.py --agent %s" % agent_path)
        lines.append(out.strip())
        if rc != 0:
            ok = False
            lines.append("%s could not be assembled" % what)
            continue
        if not os.path.exists(out_path):
            ok = False
            lines.append("%s produced no assembled script" % what)
            continue
        # the assembled script must parse
        rc2, out2 = run([node, "--check", out_path], timeout=120)
        if rc2 != 0:
            ok = False
            lines.append("%s's assembled script does not parse:\n%s"
                         % (what, out2[:1500]))
        else:
            lines.append("%s's assembled script parses (%d bytes)"
                         % (what, os.path.getsize(out_path)))
        # and the layer must be in it, exactly once
        src = open(out_path, errors="replace").read()
        for fn in ("isReadable", "readOutLen", "readValueArg"):
            n = src.count("function %s(" % fn)
            if n != 1:
                ok = False
                lines.append("%s is defined %d times in %s's assembled "
                             "script, expected exactly 1"
                             % (fn, n, what))
    return ok, "\n".join(lines)
