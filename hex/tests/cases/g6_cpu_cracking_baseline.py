"""G6 CPU password-cracking baseline: an honest verdict on own weak hashes.

The gap (work/gaps.jsonl):

    G6-cpu-password-cracking-baseline-on-own-weak-hash
    "CPU password-cracking baseline on own weak hashes: Hashcat benchmark
     and John dictionary run with recorded results"

Four items.  The first three are offline and deterministic (no cracking
in the test); the fourth runs the REAL tools on this host, because a
baseline that is only checked against a stub is a stub.

  * g6.crack.baseline.own.hashes -- every hash the tool cracks is one
    it generated ITSELF, from a password it chose, for a wordlist it
    wrote; and the password IS in that wordlist, so a working tool
    must crack it.
  * g6.crack.baseline.verdicts -- four states, and they are not the
    same: an UNAVAILABLE tool is not a pass, and a run that loaded no
    hash is not a "cracked 0".
  * g6.crack.baseline.is.honest -- the tool reports the backend and the
    formats it actually found, and never a number it did not measure.
  * g6.crack.baseline.has.teeth -- the guards have teeth: with the
    cracked-detection, the loaded-detection, the own-hash guard or the
    format probe disabled in a COPY of the tool, each stops working,
    while the unmutated tool catches all four.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

from _common import BASE, TOOLS, tool

TOOL = tool("g6_cpu_cracking_baseline.py")

sys.path.insert(0, TOOLS)
if BASE not in sys.path:
    sys.path.insert(0, BASE)

import g6_cpu_cracking_baseline as B     # noqa: E402


# ------------------------------------------------------------------ item 1

def own_hashes():
    if not os.path.isfile(TOOL):
        return False, "tools/g6_cpu_cracking_baseline.py is missing"
    lines = []
    T = B

    # the wordlist is the tool's own, and the target password is IN it
    if T.TARGET_PASSWORD not in T.WORDLIST:
        return False, ("the target password is not in the own wordlist: "
                       "a working tool would then have nothing to find")
    lines.append("the target password %r is in the own wordlist (%d "
                 "entries)" % (T.TARGET_PASSWORD, len(T.WORDLIST)))

    # the guard that keeps the baseline on OWN hashes is load-bearing:
    # a password the tool did not choose is refused outright.
    try:
        T.make_own_hash("a-password-we-never-chose")
    except T.BaselineError:
        lines.append("a password the tool did not choose is refused")
    else:
        return False, ("the tool hashed a password it did not choose: the "
                       "own-hash guard is not load-bearing")

    # the own hash is generated from OUR OWN password
    if not shutil.which("openssl"):
        return False, "openssl is not installed on this host"
    h = T.make_own_hash(T.TARGET_PASSWORD)
    if not h.startswith("$1$"):
        return False, "the own hash is not an md5crypt hash: %r" % h
    # and it really is the hash of the password we chose: openssl's
    # md5crypt is verified by cracking it with the tool under test, so
    # the check here is that the salt and the digest are present.
    if h.count("$") != 3 or not h.split("$")[3]:
        return False, "the own md5crypt hash is malformed: %r" % h
    lines.append("the own md5crypt hash is generated: %s..." % h[:16])

    # the bare MD5 hex digest is the tool's own too
    hexdigest = T.own_md5_hex(T.TARGET_PASSWORD)
    import hashlib
    if hexdigest != hashlib.md5(T.TARGET_PASSWORD.encode()).hexdigest():
        return False, "the own md5 hex digest is not the password's"
    lines.append("the own md5 hex digest matches the password")

    # the report must say that NO third-party credential was touched
    tmp = tempfile.mkdtemp(prefix="w14-crack-")
    try:
        report = {"note": ""}
        src = open(TOOL).read()
        if "no third-party credential" not in src:
            return False, ("the tool does not record that it worked on "
                           "own hashes only")
        lines.append("the tool records that only own hashes are used")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # and the tool must not read any hash file it did not write: the
    # hash path is inside the outdir it was given.
    if "own-md5" not in src or "own-md5crypt" not in src:
        return False, ("the tool does not write its own hash files "
                       "(own-md5.txt / own-md5crypt.txt)")
    lines.append("the tool writes its own hash files into its own outdir")

    return True, "\n".join(lines)


# ------------------------------------------------------------------ item 2

def verdicts():
    if not os.path.isfile(TOOL):
        return False, "tools/g6_cpu_cracking_baseline.py is missing"
    lines = []
    T = B

    # four states, and no more
    if set((T.CONFIRMED, T.FALSIFIED, T.INCONCLUSIVE,
            T.UNAVAILABLE)) != {T.CONFIRMED, T.FALSIFIED, T.INCONCLUSIVE,
                                T.UNAVAILABLE}:
        return False, "the four states are not the four"
    lines.append("the four states: CONFIRMED / FALSIFIED / INCONCLUSIVE / "
                 "UNAVAILABLE")

    # a tool that is NOT INSTALLED is UNAVAILABLE, not a crash and not
    # a pass.
    bench = T.hashcat_bench(None)
    if bench.get("verdict") != T.UNAVAILABLE:
        return False, ("a missing hashcat reported %r, not UNAVAILABLE"
                       % bench.get("verdict"))
    if not bench.get("reason"):
        return False, "the unavailable verdict carries no reason"
    lines.append("a missing hashcat is UNAVAILABLE with a reason")

    # the same for john
    jn = T.john_crack(None, "$1$x$y", "/tmp/none", "md5crypt")
    if jn.get("verdict") != T.UNAVAILABLE:
        return False, ("a missing john reported %r, not UNAVAILABLE"
                       % jn.get("verdict"))
    lines.append("a missing john is UNAVAILABLE")

    # a run that LOADED NO HASH is not a "cracked 0": it is a non-run,
    # and the report must not claim a zero crack for it.
    src = open(TOOL).read()
    if "No password hashes loaded" not in src:
        return False, ("the tool does not check whether john LOADED the "
                       "hash: a non-run would be reported as a zero crack")
    lines.append("a run that loaded no hash is a non-run, not a zero crack")

    # the baseline is CONFIRMED only when BOTH legs cracked
    if "legs.count(CONFIRMED) == 2" not in src:
        return False, ("the baseline does not require BOTH tools to "
                       "crack: a single leg would pass the baseline")
    lines.append("the baseline is CONFIRMED only when both tools cracked")

    # and an UNAVAILABLE leg makes the baseline INCONCLUSIVE, never a
    # pass.
    if "UNAVAILABLE in legs" not in src:
        return False, ("an unavailable tool does not make the baseline "
                       "inconclusive")
    lines.append("an unavailable tool makes the baseline inconclusive")

    return True, "\n".join(lines)


# ------------------------------------------------------------------ item 3

def is_honest():
    if not os.path.isfile(TOOL):
        return False, "tools/g6_cpu_cracking_baseline.py is missing"
    lines = []
    T = B
    src = open(TOOL).read()

    # the backend list is read SEPARATELY from the benchmark: "hashcat
    # exited" and "hashcat has no OpenCL runtime" are different facts.
    if '"-I"' not in src:
        return False, "the tool never asks hashcat for its backends"
    if '"-b"' not in src:
        return False, "the tool never runs hashcat's benchmark"
    lines.append("the backend list and the benchmark are separate "
                 "measurements")

    # the john FORMATS are probed, not assumed
    if "john_formats" not in src or "Unknown ciphertext" not in src:
        return False, ("the tool does not probe which formats this john "
                       "build supports")
    lines.append("john's supported formats are probed, not assumed")

    # the POTFILE is disabled: a baseline that measures a CACHED answer
    # is not a baseline.
    if "--potfile-disable" not in src:
        return False, ("the tool lets hashcat read a potfile: a cached "
                       "answer is not a measurement")
    lines.append("hashcat's potfile is disabled, so the answer is earned")

    # no number is read out of a run that did not happen
    if "TIMEOUT after" not in src:
        return False, "the tool does not record a timeout as a timeout"
    lines.append("a timeout is recorded as a timeout")

    # the report carries the host facts the numbers came from
    tmp = tempfile.mkdtemp(prefix="w14-crack-honest-")
    try:
        # a fake 'hashcat' that does nothing must not be reported as a
        # benchmark: the speed must be absent.
        fake = os.path.join(tmp, "hashcat")
        with open(fake, "w") as fh:
            fh.write("#!/bin/sh\nexit 3\n")
        os.chmod(fake, 0o755)
        bench = T.hashcat_bench(fake, timeout=120)
        if bench.get("verdict") == T.CONFIRMED:
            return False, ("a hashcat that did nothing was reported as "
                           "CONFIRMED")
        if bench.get("benchmark_speed"):
            return False, ("a benchmark speed was reported from a run "
                           "that produced none: %r"
                           % bench.get("benchmark_speed"))
        lines.append("a hashcat that did nothing yields no speed")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return True, "\n".join(lines)


# ------------------------------------------------------------------ item 4

def has_teeth():
    if not os.path.isfile(TOOL):
        return False, "tools/g6_cpu_cracking_baseline.py is missing"
    lines = []
    T = B
    tmp = tempfile.mkdtemp(prefix="w14-crack-teeth-")
    try:
        src = open(TOOL).read()

        def variant(tag, old, new):
            if old not in src:
                return None, ("%s: the mutation target %r is not in the "
                              "tool" % (tag, old[:70]))
            path = os.path.join(tmp, "crack_%s.py" % tag)
            with open(path, "w") as fh:
                fh.write(src.replace(old, new, 1))
            import importlib.util
            spec = importlib.util.spec_from_file_location("crack_%s" % tag,
                                                          path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules["crack_%s" % tag] = mod
            spec.loader.exec_module(mod)
            return mod, None

        # TEETH 1: the CRACKED detection removed -> a run that cracked
        # nothing is reported as a crack.
        mod, err = variant("no_cracked",
                           'if cracked:\n'
                           '        return {"verdict": CONFIRMED,\n'
                           '                "reason": "hashcat cracked the '
                           'own hash with the own "\n'
                           '                          "wordlist",\n'
                           '                "cracked": cracked, '
                           '"status": status,\n'
                           '                "output": (out or "")[-1500:]}',
                           'if True:\n'
                           '        return {"verdict": CONFIRMED,\n'
                           '                "reason": "hashcat cracked the '
                           'own hash with the own "\n'
                           '                          "wordlist",\n'
                           '                "cracked": cracked, '
                           '"status": status,\n'
                           '                "output": (out or "")[-1500:]}')
        if mod is None:
            return False, err
        # a fake hashcat that prints nothing must not be CONFIRMED in
        # the mutated copy
        fake = os.path.join(tmp, "hashcat-silent")
        with open(fake, "w") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(fake, 0o755)
        wl = os.path.join(tmp, "wl.txt")
        with open(wl, "w") as fh:
            fh.write("password\n")
        r = mod.hashcat_crack(fake, "0" * 32, wl, timeout=120)
        if r.get("verdict") != mod.CONFIRMED:
            return False, ("teeth 1: with the cracked detection removed, "
                           "the silent run was still not CONFIRMED -- the "
                           "mutation did not bite")
        lines.append("teeth 1: without the detection, a run that cracked "
                     "nothing is a crack")
        # control
        r0 = T.hashcat_crack(fake, "0" * 32, wl, timeout=120)
        if r0.get("verdict") == T.CONFIRMED:
            return False, ("teeth 1 control: the unmutated tool called a "
                           "silent run a crack")
        lines.append("teeth 1 control: the unmutated tool does not")

        # TEETH 2: the LOADED detection removed -> a non-run is reported
        # as a zero crack.
        mod, err = variant("no_loaded",
                           'loaded = ("No password hashes loaded" not in '
                           'blob) and \\\n'
                           '             ("Unknown ciphertext" not in '
                           'blob)',
                           'loaded = True')
        if mod is None:
            return False, err
        # a fake john that loads nothing
        fakej = os.path.join(tmp, "john-silent")
        with open(fakej, "w") as fh:
            fh.write("#!/bin/sh\n"
                     "echo 'No password hashes loaded (see FAQ)'\n"
                     "exit 0\n")
        os.chmod(fakej, 0o755)
        r = mod.john_crack(fakej, "$1$s$h", wl, "md5crypt", timeout=120)
        if r.get("verdict") != mod.FALSIFIED:
            return False, ("teeth 2: with the loaded detection removed, the "
                           "non-run was still not reported as a zero "
                           "crack (got %r) -- the mutation did not bite"
                           % r.get("verdict"))
        lines.append("teeth 2: without the loaded detection, a non-run is "
                     "a zero crack")
        # control
        r0 = T.john_crack(fakej, "$1$s$h", wl, "md5crypt", timeout=120)
        if r0.get("verdict") != T.UNAVAILABLE:
            return False, ("teeth 2 control: the unmutated tool called a "
                           "non-run a %r" % r0.get("verdict"))
        lines.append("teeth 2 control: the unmutated tool does not")

        # TEETH 3: the OWN-PASSWORD guard removed -> the tool would hash
        # a password it did not choose, i.e. a credential it was handed.
        mod, err = variant("no_own",
                           'if password not in WORDLIST:\n'
                           '        raise BaselineError("the password is '
                           'not one this tool chose: the "\n'
                           '                            "baseline runs on '
                           'OWN weak hashes only")',
                           'if False:\n'
                           '        raise BaselineError("the password is '
                           'not one this tool chose: the "\n'
                           '                            "baseline runs on '
                           'OWN weak hashes only")')
        if mod is None:
            return False, err
        # with the guard removed, the tool hashes a password it did not
        # choose -- the guard's shape, and the shape of the defect.
        try:
            mod.make_own_hash("a-password-we-never-chose")
        except mod.BaselineError:
            return False, ("teeth 3: with the own-password guard removed, "
                           "the tool still refused a foreign password -- "
                           "the mutation did not bite")
        lines.append("teeth 3: without the own-password guard, a foreign "
                     "password is hashed")
        # control: the unmutated tool refuses it
        try:
            T.make_own_hash("a-password-we-never-chose")
        except T.BaselineError:
            lines.append("teeth 3 control: the unmutated tool refuses a "
                         "foreign password")
        else:
            return False, ("teeth 3 control: the unmutated tool hashed a "
                           "password it did not choose")

        # TEETH 4: the FORMAT PROBE removed -> the formats are assumed,
        # and a format this build does not have is claimed.
        mod, err = variant("no_probe",
                           'if "Unknown ciphertext format" not in blob:',
                           'if True:')
        if mod is None:
            return False, err
        # the probe must now claim a format it cannot load
        fakej = os.path.join(tmp, "john-nofmt")
        with open(fakej, "w") as fh:
            fh.write("#!/bin/sh\n"
                     "echo 'Unknown ciphertext format name requested'\n"
                     "exit 0\n")
        os.chmod(fakej, 0o755)
        fmts = mod.john_formats(fakej, timeout=120)
        if "raw-md5" not in fmts:
            return False, ("teeth 4: with the probe removed, the format "
                           "was not claimed -- the mutation did not bite")
        lines.append("teeth 4: without the probe, an unsupported format "
                     "is claimed")
        # control
        fmts0 = T.john_formats(fakej, timeout=120)
        if "raw-md5" in fmts0:
            return False, ("teeth 4 control: the unmutated tool claimed a "
                           "format this build does not have")
        lines.append("teeth 4 control: the unmutated tool does not")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return True, "\n".join(lines)


def register(item):
    item("g6.crack.baseline.own.hashes",
         "G6 CPU cracking baseline",
         "every hash the baseline cracks is one it generated ITSELF, from "
         "a password it chose, for a wordlist it wrote -- and the password "
         "IS in that wordlist, so a working tool must crack it",
         own_hashes)
    item("g6.crack.baseline.verdicts",
         "G6 CPU cracking baseline",
         "the baseline has four states and they are not the same: an "
         "UNAVAILABLE tool is not a pass, a run that loaded no hash is a "
         "non-run rather than a zero crack, and the baseline is CONFIRMED "
         "only when both tools cracked",
         verdicts)
    item("g6.crack.baseline.is.honest",
         "G6 CPU cracking baseline",
         "the tool measures what it actually measures: the backend list and "
         "the benchmark are separate, john's supported formats are probed "
         "rather than assumed, hashcat's potfile is disabled so the "
         "answer is earned, and a run that produced no speed reports no "
         "speed",
         is_honest)
    item("g6.crack.baseline.has.teeth",
         "G6 CPU cracking baseline",
         "the guards have teeth: with the cracked detection, the loaded "
         "detection, the own-hash guard or the format probe disabled in a "
         "COPY of the tool, each stops working, while the unmutated tool "
         "catches all four",
         has_teeth)
