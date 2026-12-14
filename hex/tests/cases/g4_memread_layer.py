#!/usr/bin/env python3
"""Prove the memory-read layer test HAS TEETH.

A test that passes on the fixed code and also passes on the broken code
proves nothing.  This script takes the L1 agent, REVERTS each of the
four measured bugs in the memory-read layer, and runs the host-side
layer test against each reverted copy.

The gate: every reverted copy must make the layer test FAIL.  If a
reversion slips through, the test does not actually cover that bug, and
the coverage claim is false.

THIS IS A REGRESSION CASE, so it runs in the platform's own suite.
"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))          # tests/cases
BASE = os.path.dirname(os.path.dirname(HERE))             # platform-improve
UNCRACKABLE = os.path.join(BASE, "work", "samples", "round4", "uncrackable")
AGENT = os.path.join(UNCRACKABLE, "g4_memread.js")
TEST = os.path.join(UNCRACKABLE, "test_memread_layer.js")
SCRATCH = os.path.join(BASE, "work", "tmp", "memread-regress")

# Each entry: (name, the exact text to replace, the replacement).
# The replacement restores the ORIGINAL, MEASURED-BUGGY code.
REVERTS = [
    (
        "readOutLen dereferences the length pointer twice",
        """        const n = outlPtr.readS32();
        if (n < 0 || n > 65536) return 0;
        return n;""",
        """        const v = outlPtr.readPointer();
        if (!v || v.isNull()) return 0;
        if (!isReadable(v, 4)) return 0;
        const n = v.readS32();
        if (n < 0 || n > 65536) return 0;
        return n;""",
    ),
    (
        "the value-argument helper is address-checked",
        """function readValueArg(args, index) {
    try {
        const v = args[index].toInt32();
        return (v < 0 || v > 0x7fffffff) ? 0 : v;
    } catch (e) {
        return 0;
    }
}""",
        """function readValueArg(args, index) {
    try {
        if (isReadable(args[index], 4)) return args[index].readS32();
        return 0;
    } catch (e) {
        return 0;
    }
}""",
    ),
    (
        "the key-length branch reads the length as a pointer",
        """    const klen = readValueArg(args, 3);""",
        """    let klen = 0;
    try {
        if (isReadable(args[3], 4)) klen = args[3].readS32();
    } catch (e) { klen = 0; }""",
    ),
    (
        "an empty read is accepted as a key",
        """function isPlausibleKey(hex) {
    if (!hex || hex.length === 0) return false;""",
        """function isPlausibleKey(hex) {
    if (hex === null || hex === undefined) return false;""",
    ),
]


def main():
    node = shutil.which("node") or shutil.which("nodejs")
    if not node:
        print("no node on the host -- the memory-read layer cannot be "
              "tested here")
        return 2

    if not os.path.exists(AGENT) or not os.path.exists(TEST):
        print("missing the agent or the layer test")
        return 2

    # the fixed agent must PASS
    r = subprocess.run([node, TEST, AGENT], capture_output=True, text=True,
                       timeout=180)
    if r.returncode != 0:
        print("the FIXED agent does not pass the layer test -- the test "
              "itself is broken")
        print(r.stdout[-3000:])
        return 1
    print("the fixed agent passes the layer test")

    os.makedirs(SCRATCH, exist_ok=True)
    problems = []
    for name, old, new in REVERTS:
        src = open(AGENT).read()
        if old not in src:
            problems.append("the reversion %r does not match the agent "
                            "any more -- the test or the agent has drifted"
                            % name)
            continue
        reverted = src.replace(old, new, 1)
        path = os.path.join(SCRATCH, "agent_reverted_%d.js" % len(problems))
        with open(path, "w") as fh:
            fh.write(reverted)
        r = subprocess.run([node, TEST, path], capture_output=True, text=True,
                           timeout=180)
        if r.returncode == 0:
            problems.append("the reversion %r STILL PASSES -- the layer "
                            "test does not cover that bug" % name)
        else:
            fails = [ln.strip() for ln in r.stdout.splitlines()
                     if ln.strip().startswith("[FAIL]")]
            print("the reversion %r makes the test fail, as it must "
                  "(%d failing checks)" % (name, len(fails)))
            for ln in fails:
                print("    %s" % ln)

    if problems:
        print("")
        for p in problems:
            print("PROBLEM: %s" % p)
        return 1
    print("")
    print("every measured bug in the memory-read layer is covered by the "
          "host-side test")
    return 0


if __name__ == "__main__":
    sys.exit(main())
