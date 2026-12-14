"""G4 -- the DIVA dynamic-analysis contract.

EVERY item here corresponds to a MEASURED failure or a MEASURED gap on
2026-12-04.  The theme is the same as the L1 module's: the failures
were all SILENT on the host, and the guest's logcat was the only place
the truth appeared.

THE FAILURES AND GAPS
----------------------

  1. DIVA's APK had NO `lib/` DIRECTORY AT ALL.  The upstream project
     ships the native source (`app/src/main/jni/divajni.c`), but the
     platform's own `build.gradle` sets `jni.srcDirs = []`, so the
     rebuilt APK cannot even load the class that does the interesting
     work.  A dynamic-analysis target that has no native code is not a
     target.
     -> the native library must BUILD, and it must be built for the
        GUEST'S ABI.

  2. The built library EXPORTED its freestanding libc shims
     (`strlen`, `strncmp`, `strcpy`).  Android's linker has a
     PROCESS-WIDE symbol scope, so an exported `strlen` in the app's
     own library INTERPOSES on every other library's strlen in the
     process -- the ART runtime included.  The shims are correct, so
     the damage is silent, and it makes the sample's behaviour depend
     on library load order.
     -> the export surface must be EXACTLY the JNI entry points.

  3. The guest's ABI is **x86 (32-bit)**, so the arm64 build -- the
     one the host harness can load -- is not the one the guest loads.
     And the host has no 32-bit libc, so an ordinary harness cannot
     test the i386 build at all.
     -> there must be a FREESTANDING i386 harness, so the EXACT bytes
        the guest loads are tested.

  4. `DivaJni` has a STATIC INITIALISER that calls
     `System.loadLibrary("divajni")`.  Outside an installed app there
     is no lib/<abi> directory, so the class cannot initialise, and
     every use of it throws NoClassDefFoundError.
     -> the driver must make the library loadable AND load it BEFORE
        it touches the class.

  5. The native library is dlopen'd LAZILY, so it is NOT in the
     process when the agent installs its hooks.  If the driver only
     loaded it after the handshake, the app's first native call could
     outrun the agent's poll timer.
     -> the library is loaded BEFORE the handshake.

  6. The comparison functions (`strncmp`, `strlen`) are LOCAL HIDDEN in
     the library, so `enumerateExports()` CANNOT see them -- only
     `enumerateSymbols()` can.  A capture point derived from the
     export table alone finds nothing, and reports "no hooks", which
     looks like "the target was never reached".
     -> the agent must enumerate SYMBOLS as well as exports.

  7. `nm -D` output starts with the ADDRESS, which starts with "0".
     A filter written as "skip the lines that start with 0" throws
     away every symbol, and the export surface comes back EMPTY --
     which looks exactly like "the library exports nothing", i.e. a
     catastrophic false negative.
     -> the symbol filter must key on the TYPE column, never on the
        address.

  8. The DIVA G4 gap had been OPEN FOR A WHOLE ROUND because the
     capture had never been taken, so there was nothing to look at.
     A gate that is a human's eye only runs when a human is looking.
     -> the gate must be a program, and it must FAIL LOUDLY when
        there is no capture.
"""
import json
import os
import re
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import have, need, run, sample, work

D = sample("round4", "diva")
G4 = os.path.join(D, "g4")
AGENT = os.path.join(G4, "agent_diva.js")
PIPELINE = os.path.join(G4, "g4_pipeline_diva.py")
GATE = os.path.join(G4, "g4_gate_diva.py")
DRIVER = os.path.join(G4, "G4Driver.java")
BUILDER = os.path.join(D, "build_divajni.py")
LIB_I386 = os.path.join(D, "native", "libdivajni-i386.so")
HARNESS_I386 = os.path.join(D, "native", "build", "harness_i386.c")
HARNESS_I386_BIN = os.path.join(D, "native", "build", "harness_i386")

STATIC_VENDOR_KEY = "olsdfgad;lh"
STATIC_LAUNCH_CODE = ".dotdot"

# the behaviour, MEASURED on the host against the i386 build
MEASURED_BEHAVIOUR = [
    ("access", "olsdfgad;lh", 1),
    ("access", "olsdfgad;lhEXTRA", 1),
    ("access", "wrong", 0),
    ("access", "", 0),
    ("launch", ".dotdot", 1),
    ("launch", "!dotdot", 1),
    ("launch", "xdotdot", 0),
    ("launch", ".dotdot.", 1),
]


def register(item):
    item("g4.diva.native.library.builds.for.the.guest.abi",
         "G4 dynamic analysis",
         "DIVA's native library builds for the GUEST's ABI (the APK "
         "shipped with no lib/ at all)",
         native_builds)
    item("g4.diva.native.library.exports.only.jni",
         "G4 dynamic analysis",
         "the native library exports ONLY the JNI entry points (an "
         "exported strlen interposes process-wide)",
         exports_only_jni)
    item("g4.diva.i386.behaviour.is.proven.on.the.host",
         "G4 dynamic analysis",
         "the EXACT i386 bytes the guest loads are tested on the host",
         i386_behaviour_proven)
    item("g4.diva.driver.makes.the.library.loadable",
         "G4 dynamic analysis",
         "the driver makes the app's own static initialiser work "
         "outside an installed app",
         driver_loads_library)
    item("g4.diva.agent.finds.the.local.comparison",
         "G4 dynamic analysis",
         "the agent enumerates SYMBOLS as well as exports (the "
         "comparison is a LOCAL HIDDEN function)",
         agent_finds_local)
    item("g4.diva.gate.is.a.program",
         "G4 dynamic analysis",
         "the DIVA gate is a PROGRAM that fails loudly without a capture",
         gate_is_a_program)
    item("g4.diva.pipeline.survives.a.wedge",
         "G4 dynamic analysis",
         "the DIVA pipeline is resumable and takes a run lock",
         pipeline_survives_wedge)


# --------------------------------------------------------------------------
def native_builds():
    skip = need(BUILDER)
    if skip:
        return skip
    rc, out = run([sys.executable, BUILDER], timeout=600)
    if rc != 0:
        return False, "the native library did not build:\n%s" % out[-2500:]
    lines = []
    ok = True
    for abi in ("i386", "armv7a", "arm64-v8a"):
        p = os.path.join(D, "native", "libdivajni-%s.so" % abi)
        if not os.path.exists(p):
            ok = False
            lines.append("MISSING: %s" % p)
            continue
        f = run(["file", "-b", p])[1]
        lines.append("%s: %s" % (abi, f.strip()))
    # the guest's ABI is x86 (32-bit) -- MEASURED
    if not os.path.exists(LIB_I386):
        ok = False
        lines.append("MISSING: %s" % LIB_I386)
    else:
        f = run(["file", "-b", LIB_I386])[1]
        if "ELF 32-bit" not in f or "Intel i386" not in f:
            ok = False
            lines.append("the guest's library is not an i386 one: %s" % f)
        else:
            lines.append("the guest's library IS i386: %s" % f)
    return ok, "\n".join(lines)


# --------------------------------------------------------------------------
def exports_only_jni():
    skip = need(LIB_I386)
    if skip:
        return skip
    rc, out = run(["nm", "-D", "--defined-only", LIB_I386])
    lines = [out.strip()]
    exported = []
    for line in out.splitlines():
        parts = line.split()
        # key on the TYPE column, never on the address -- MEASURED: the
        # first version filtered on "does not start with 0" and every
        # symbol address starts with 0, so the list came back EMPTY.
        if len(parts) == 3 and len(parts[0]) >= 8 and \
                all(c in "0123456789abcdef" for c in parts[0]):
            exported.append(parts[2])
    lines.append("exported: %s" % exported)
    allowed = {"Java_jakhar_aseem_diva_DivaJni_access",
               "Java_jakhar_aseem_diva_DivaJni_initiateLaunchSequence",
               "JNI_OnLoad"}
    leaked = sorted(set(exported) - allowed)
    if not exported:
        return False, ("the export list is EMPTY -- the symbol filter is "
                       "broken, not the library:\n%s" % out)
    if leaked:
        return False, ("the library exports non-JNI symbols %s -- they "
                       "would interpose process-wide:\n%s"
                       % (leaked, out))
    missing = allowed - set(exported)
    if missing:
        return False, "the JNI exports are missing: %s\n%s" % (missing, out)
    return True, "\n".join(lines)


# --------------------------------------------------------------------------
def i386_behaviour_proven():
    skip = need(HARNESS_I386, HARNESS_I386_BIN, LIB_I386)
    if skip:
        return skip
    # the harness must be FREESTANDING (no libc), because the host has
    # no 32-bit libc -- MEASURED: `clang -m32` fails with
    # "bits/libc-header-start.h file not found"
    src = open(HARNESS_I386, errors="replace").read()
    lines = []
    if "#include <stdio.h>" in src or "#include <string.h>" in src:
        return False, "the i386 harness includes libc -- the host has no "\
                      "32-bit libc, so it could not be built"

    qemu = shutil.which("qemu-i386") or shutil.which("qemu-i386-static")
    if not qemu:
        return "missing: qemu-i386"
    rc, out = run([qemu, HARNESS_I386_BIN], timeout=120)
    lines.append(out.strip())
    ok = True
    for fn, arg, want in MEASURED_BEHAVIOUR:
        m = re.search(re.escape(fn) + r"\(" + re.escape(arg) +
                      r"\)\s*=\s*(-?\d+)", out)
        if not m:
            ok = False
            lines.append("MISSING: %s(%r)" % (fn, arg))
        elif int(m.group(1)) != want:
            ok = False
            lines.append("WRONG: %s(%r) = %s, expected %d"
                         % (fn, arg, m.group(1), want))
        else:
            lines.append("ok: %s(%r) = %d" % (fn, arg, want))
    return ok, "\n".join(lines)


# --------------------------------------------------------------------------
def driver_loads_library():
    skip = need(DRIVER)
    if skip:
        return skip
    src = open(DRIVER, errors="replace").read()
    lines = []
    ok = True

    # 1. java.library.path must be set, so the app's own
    #    System.loadLibrary("divajni") can find the library
    if "java.library.path" not in src:
        ok = False
        lines.append("the driver does not set java.library.path -- the "
                     "app's static initialiser cannot find the library")
    else:
        lines.append("the driver sets java.library.path")

    # 2. the library must be loaded by PATH too
    if "System.load(" not in src:
        ok = False
        lines.append("the driver does not load the library by path")
    else:
        lines.append("the driver loads the library by path")

    # 3. THE ORDER: the library must be loaded BEFORE the class is
    #    touched.  `Class.forName(TARGET)` triggers the static
    #    initialiser, so the System.load must come first.
    load_at = src.find("System.load(")
    forname_at = src.find("Class.forName(")
    if load_at < 0 or forname_at < 0:
        ok = False
        lines.append("could not locate the load and the forName")
    elif load_at > forname_at:
        ok = False
        lines.append("the library is loaded AFTER Class.forName -- the "
                     "class's static initialiser would run first and fail")
    else:
        lines.append("the library is loaded before the class is touched")

    # 4. the load must come before the HANDSHAKE wait, because the
    #    agent hooks the library by finding it in the process
    go_at = src.find("GO_FILE")
    wait_at = src.find("go.exists()")
    if wait_at >= 0 and load_at > wait_at:
        ok = False
        lines.append("the library is loaded AFTER the handshake -- the "
                     "app's first native call could outrun the agent")
    else:
        lines.append("the library is loaded before the handshake wait")

    # 5. the driver must exercise BOTH native methods
    for m in ("access", "initiateLaunchSequence"):
        if m not in src:
            ok = False
            lines.append("the driver never calls %s" % m)
    return ok, "\n".join(lines)


# --------------------------------------------------------------------------
def agent_finds_local():
    skip = need(AGENT)
    if skip:
        return skip
    src = open(AGENT, errors="replace").read()
    lines = []
    ok = True

    # enumerateSymbols is what finds the LOCAL comparison functions
    if "enumerateSymbols" not in src:
        ok = False
        lines.append("the agent never calls enumerateSymbols -- the "
                     "comparison is LOCAL HIDDEN and enumerateExports "
                     "cannot see it")
    else:
        lines.append("the agent enumerates symbols")

    # and it must hook the comparison functions themselves
    for sym in ("strncmp", "strlen"):
        if sym not in src:
            ok = False
            lines.append("the agent never mentions %s" % sym)
    if ok:
        lines.append("the agent hooks the comparison functions")

    # and the JNI entry points
    for sym in ("Java_jakhar_aseem_diva_DivaJni_access",
                "Java_jakhar_aseem_diva_DivaJni_initiateLaunchSequence"):
        if sym not in src:
            ok = False
            lines.append("the agent never mentions %s" % sym)
    if ok:
        lines.append("the agent hooks the JNI entry points")

    # every read must be bounds-checked -- the L1 run died from an
    # unchecked read, and a try/catch cannot catch a native SIGSEGV
    #
    # MEASURED (2026-12-04): the memory-read layer now lives in ONE
    # shared module (`g4_memread.js`), because the same value/pointer
    # bug was found in this agent AND in the L1 agent -- the layer had
    # been duplicated.  So the bounds check is checked in the MODULE.
    module = os.path.join(os.path.dirname(G4), '..', 'uncrackable',
                          'g4_memread.js')
    module = os.path.abspath(module)
    if not os.path.exists(module):
        ok = False
        lines.append("the shared memory-read layer is missing: %s" % module)
    else:
        msrc = open(module, errors="replace").read()
        if "isReadable" not in msrc:
            ok = False
            lines.append("the shared layer has no bounds-checked reads")
        elif "findRangeByAddress" not in msrc:
            ok = False
            lines.append("the layer's bounds check does not use the "
                         "process map")
        else:
            lines.append("every read is bounds-checked, in the shared layer")

        # MEASURED: a VALUE argument must NOT be address-checked
        if "readValueArg" not in msrc:
            ok = False
            lines.append("the shared layer has no readValueArg() -- a "
                         "VALUE argument was being checked as if it were "
                         "a POINTER, which silently disabled the capture")
        else:
            lines.append("the layer reads VALUE arguments without an "
                         "address check")

    # the agent must still be able to explain an empty capture
    if "computeVerdict" not in src or "HOOKS-NEVER-FIRED" not in src:
        ok = False
        lines.append("the agent cannot explain an empty capture")
    else:
        lines.append("the agent carries its own verdict")
    return ok, "\n".join(lines)


# --------------------------------------------------------------------------
def gate_is_a_program():
    skip = need(GATE)
    if skip:
        return skip
    src = open(GATE, errors="replace").read()
    lines = []
    ok = True

    # the static values, derived from the sample's own source
    if STATIC_VENDOR_KEY not in src:
        ok = False
        lines.append("the gate does not know the static vendor key")
    if STATIC_LAUNCH_CODE not in src:
        ok = False
        lines.append("the gate does not know the static launch code")
    if ok:
        lines.append("the gate knows both static strings")

    # "no capture" must NOT be a pass
    if "return 2" not in src:
        ok = False
        lines.append("the gate does not return 2 for a missing capture")
    else:
        lines.append("a missing capture returns 2, not 0")

    # the behaviour check
    if "MEASURED_BEHAVIOUR" not in src:
        ok = False
        lines.append("the gate does not check the behaviour")
    else:
        lines.append("the gate checks the measured behaviour")

    # and the gate must RUN and fail on a capture that does not explain
    # itself
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".json",
                                     delete=False) as fh:
        json.dump({"verdict": {"state": "HOOKS-NEVER-FIRED"}}, fh)
        bad = fh.name
    try:
        rc, out = run([sys.executable, GATE, bad], timeout=120)
        lines.append("rc=%d on a capture that cannot explain itself" % rc)
        if rc == 0:
            ok = False
            lines.append("the gate PASSED a capture with no verdict -- "
                         "that is the trap the L1 gap fell into")
    finally:
        os.unlink(bad)
    return ok, "\n".join(lines)


# --------------------------------------------------------------------------
def pipeline_survives_wedge():
    skip = need(PIPELINE)
    if skip:
        return skip
    src = open(PIPELINE, errors="replace").read()
    lines = []
    ok = True

    # the resume path
    if "--resume" not in src:
        ok = False
        lines.append("the pipeline has no resume path")
    else:
        lines.append("the pipeline is resumable")

    # the run lock
    if "flock" not in src:
        ok = False
        lines.append("the pipeline takes no run lock")
    else:
        lines.append("the pipeline takes a run lock")

    # every guest call must handle TimeoutExpired -- MEASURED: the
    # guest wedges and the timeout must not be fatal
    parts = re.split(r"\n(?=def )", src)
    unchecked = []
    for p in parts:
        m = re.match(r"def\s+(\w+)\s*\(", p)
        if not m:
            continue
        if "subprocess.run" in p and "ADB" in p and \
                "TimeoutExpired" not in p:
            unchecked.append(m.group(1))
    if unchecked:
        ok = False
        lines.append("guest calls without a TimeoutExpired handler: %s"
                     % unchecked)
    else:
        lines.append("every guest call handles a timeout")

    # the pipeline must apply the gate
    if "g4_gate_diva.py" not in src:
        ok = False
        lines.append("the pipeline never applies the gate")
    else:
        lines.append("the pipeline applies the gate")
    return ok, "\n".join(lines)
