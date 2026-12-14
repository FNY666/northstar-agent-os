"""G4 dynamic analysis -- the DISPLAY TOPOLOGY pre-check.

The gap is `G4-display-topology-pre-check-before-blaming-the-ap`:
P35 asks for a pre-check that records the display topology, the
DEVMODE, and the visual depth, so that a later black capture is not
read as the application's fault when the fault was the environment's.

The teeth convention (see the module docstring of the other G4 case
modules): a mutation makes the check FAIL; each mutation runs in a
fresh interpreter over a MUTATED COPY; snippet exit 0 = defect
DETECTED, non-zero = not detected; an unapplied mutation is REFUSED
(rc=2).

The CONTROL convention: the same snippet run against the UNMUTATED
source must exit NON-ZERO -- a snippet that exits 0 on every input is
a constant, not a tooth.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

TESTS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(TESTS))
TOOLS = os.path.join(ROOT, "tools", "g4")
sys.path.insert(0, TOOLS)

import display_topology_precheck as dtp   # noqa: E402

#: The scratch directory.  NOT /tmp: the /tmp volume hit its quota on
#: this host ("OSError: [Errno 122] Disk quota exceeded") because it is
#: shared with other agent windows.
SCRATCH = os.path.join(ROOT, "work")

#: The wine prefix the real host facts come from.  It is READ, never
#: written: a pre-check that mutates the environment is not a
#: pre-check.
REAL_PREFIX = "/home/muse-newapi/wine-g4/arm64"

#: The X displays this host has.  At least one of them must be up for
#: the live items to have anything to measure.
LIVE_DISPLAYS = (":99", ":1")


# --------------------------------------------------------------- helpers

def _read(name):
    with open(os.path.join(TOOLS, name)) as fh:
        return fh.read()


def _run_in(mods, snippet, timeout=300):
    """Run a snippet against MUTATED copies of the module.

    Returns (rc, output).  `rc == 2` means the mutation was NOT
    APPLIED -- the caller must report that distinctly, because a tooth
    that could not be planted is not a tooth that did not fire.
    """
    scratch = tempfile.mkdtemp(prefix="g4-dtopo-mut-", dir=SCRATCH)
    try:
        for name in os.listdir(TOOLS):
            if name.endswith(".py"):
                shutil.copyfile(os.path.join(TOOLS, name),
                                os.path.join(scratch, name))
        for name, text in mods.items():
            with open(os.path.join(scratch, name + ".py"), "w") as fh:
                fh.write(text)
        for name, text in mods.items():
            real = _read(name + ".py")
            if text == real:
                return 2, ("the mutation for %r did NOT change the "
                           "source: the replacement text was not found"
                           % name)
        env = dict(os.environ)
        env["PYTHONPATH"] = scratch
        r = subprocess.run(
            [sys.executable, "-c",
             snippet.replace("__SCRATCH_PATH__", scratch)],
            capture_output=True, text=True, timeout=timeout, env=env)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _control(snippet, mods=None):
    """The snippet must NOT detect the defect in the UNMUTATED source.

    A snippet that exits 0 on every input is a constant, not a tooth.
    """
    rc, out = _run_in(mods or {}, snippet)
    if rc == 0:
        raise AssertionError(
            "the CONTROL FAILED: the snippet reported the defect on the "
            "UNMUTATED source, so it detects nothing:\n%s" % out[-600:])
    if rc == 2:
        raise AssertionError("the CONTROL could not be run: %s" % out[-300:])
    return out


def _live_display():
    """The first of LIVE_DISPLAYS that actually answers, or None."""
    for d in LIVE_DISPLAYS:
        if dtp._xdpyinfo(d) is not None:
            return d
    return None


def _make_prefix(dest, virtual_desktop="1280x900", devmode_bpp=None,
                 rcwork=None):
    """Build a synthetic wine prefix for a fixture.

    `virtual_desktop` None means the Explorer\\Desktop key is ABSENT
    (cause (a)).  `devmode_bpp` None means no DEVMODE blob.
    `rcwork` is (w, h) for the monitor work area, or None for the
    prefix's own (1280x900).
    """
    os.makedirs(dest, exist_ok=True)
    with open(os.path.join(dest, "user.reg"), "w") as fh:
        if virtual_desktop is not None:
            fh.write("[Software\\Wine\\Explorer] 1\n#time=1\n"
                     "\"Desktop\"=\"Default\"\n\n"
                     "[Software\\Wine\\Explorer\\Desktops] 1\n#time=1\n"
                     "\"Default\"=\"%s\"\n" % virtual_desktop)
    body = []
    if rcwork is not None:
        import struct
        rect = struct.pack("<4i", 0, 0, rcwork[0], rcwork[1])
        body.append("[System\\CurrentControlSet\\Enum\\DISPLAY\\"
                    "Default_Monitor\\0000&0000\\Properties\\"
                    "{233a9ef3-afc4-4abd-b564-c32f21f1535b}\\0004] 1\n"
                    "#time=1\n@=hex(ffff1003):%s\n"
                    % ",".join("%02x" % b for b in rect))
    if devmode_bpp is not None:
        import struct
        blob = bytearray(220)
        struct.pack_into("<I", blob, 0x2C, 1280)
        struct.pack_into("<I", blob, 0x30, 900)
        struct.pack_into("<I", blob, 0x44, devmode_bpp)
        struct.pack_into("<I", blob, 0x54, 60)
        body.append("[System\\CurrentControlSet\\Control\\Video\\"
                    "{11111111-2222-3333-4444-555555555555}\\0000] 1\n"
                    "#time=1\n\"Current\"=hex(ffff0000):%s\n"
                    % ",".join("%02x" % b for b in blob))
    with open(os.path.join(dest, "system.reg"), "w") as fh:
        fh.write("[System\\CurrentControlSet] 1\n#time=1\n")
        for b in body:
            fh.write(b + "\n")
    with open(os.path.join(dest, "userdef.reg"), "w") as fh:
        fh.write("")
    return dest


# ------------------------------------------------------------- the checks

def check_the_precheck_measures_the_real_topology():
    """The pre-check measures the LIVE display and the LIVE prefix.

    The receipt must name the SOURCE of every resolution it reports --
    P37: "a G4 receipt that reports a resolution must state whether the
    value came from the X server or from the registry".
    """
    display = _live_display()
    if display is None:
        return False, ("no X display answered on %s, so there is "
                       "nothing to measure" % (LIVE_DISPLAYS,))
    receipt = dtp.precheck(display=display, prefix=REAL_PREFIX)
    problems = []
    if receipt["verdict"] == "UNVERIFIED":
        return False, ("the pre-check could not verify the live "
                       "topology: %s" % "; ".join(receipt["reasons"]))
    x = receipt["facts"].get("x_server")
    if not x:
        problems.append("the receipt carries no X server facts")
    else:
        if not x.get("width") or not x.get("height"):
            problems.append("the X server's size was not measured")
        if x.get("root_depth") in (None, 0):
            problems.append("the X server's root depth was not measured")
        if x.get("visual_depths") is None:
            problems.append("the visual depths were not measured")
        if "has_argb_visual" not in x:
            problems.append("the ARGB-visual fact was not measured")
    auth = receipt["facts"].get("authoritative_resolution")
    if not auth:
        problems.append("the receipt names no authoritative resolution")
    else:
        if not auth.get("source"):
            problems.append("the authoritative resolution does not name "
                            "its source")
        if not auth.get("width") or not auth.get("height"):
            problems.append("the authoritative resolution has no size")
    vd = (receipt["facts"].get("wine_registry") or {}).get(
        "virtual_desktop") or {}
    if "configured" not in vd:
        problems.append("the virtual desktop was not measured")
    if problems:
        return False, "; ".join(problems)
    print("the live topology was measured: %s" % json.dumps(auth,
                                                            sort_keys=True))
    return True, ("the pre-check measured the live display %s and the "
                  "live prefix, and named the source of the "
                  "authoritative resolution" % display)


def check_the_precheck_detects_each_known_cause():
    """Each of the three documented causes must be DETECTED.

    The causes are round 4's, measured:
      (a) no virtual desktop -> the window is clamped to 65535x1;
      (b) a stale registry cache that disagrees with the X server;
      (c) a 32-bit DEVMODE on a server with no ARGB visual.
    """
    display = _live_display()
    if display is None:
        return False, ("no X display answered on %s, so the detection "
                       "cannot be exercised" % (LIVE_DISPLAYS,))
    problems = []
    results = []
    tmp = tempfile.mkdtemp(prefix="g4-dtopo-fix-", dir=SCRATCH)
    try:
        # (a) no virtual desktop -- the Explorer\\Desktop key is ABSENT
        pfx = _make_prefix(os.path.join(tmp, "a"), virtual_desktop=None)
        r = dtp.precheck(display=display, prefix=pfx)
        causes = [s["cause"] for s in r["suspects"]]
        if "no-virtual-desktop" not in causes:
            problems.append("cause (a) (no virtual desktop) was NOT "
                            "detected: %r" % causes)
        else:
            results.append("(a) no-virtual-desktop detected")

        # (b) the registry cache disagrees with the X server
        x = dtp._xdpyinfo(display)
        other = (x["width"] + 64, x["height"] + 32)
        pfx = _make_prefix(os.path.join(tmp, "b"), rcwork=other)
        r = dtp.precheck(display=display, prefix=pfx)
        causes = [s["cause"] for s in r["suspects"]]
        if "registry-cache-disagrees-with-the-x-server" not in causes:
            problems.append("cause (b) (the registry cache disagrees with "
                            "the X server) was NOT detected: %r" % causes)
        else:
            results.append("(b) registry-cache-disagrees detected")

        # (c) a 32-bit DEVMODE with no ARGB visual.  The X server must
        # really have no ARGB visual, or this cause cannot apply.
        if not x.get("has_argb_visual"):
            pfx = _make_prefix(os.path.join(tmp, "c"), devmode_bpp=32)
            r = dtp.precheck(display=display, prefix=pfx)
            causes = [s["cause"] for s in r["suspects"]]
            if "32-bit-devmode-without-an-argb-visual" not in causes:
                problems.append("cause (c) (a 32-bit DEVMODE with no "
                                "ARGB visual) was NOT detected: %r"
                                % causes)
            else:
                results.append("(c) 32-bit-devmode detected")
        else:
            results.append("(c) SKIPPED: this display HAS an ARGB "
                           "visual, so the cause cannot apply here")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if problems:
        return False, "; ".join(problems)
    print("; ".join(results))
    return True, ("the pre-check detected %s" % "; ".join(results))


def check_the_precheck_never_blames_the_app():
    """The verdict is about the ENVIRONMENT, never the application.

    A pre-check that says "the app is at fault" is the defect P35
    warns about, in the opposite direction.
    """
    problems = []
    tmp = tempfile.mkdtemp(prefix="g4-dtopo-fix-", dir=SCRATCH)
    try:
        for name, kwargs in (("nodesktop", {"virtual_desktop": None}),
                             ("bpp32", {"devmode_bpp": 32}),
                             ("stale", {"rcwork": (800, 600)})):
            pfx = _make_prefix(os.path.join(tmp, name), **kwargs)
            receipt = dtp.precheck(display=":99", prefix=pfx)
            blob = json.dumps(receipt).lower()
            for word in ("the application is at fault",
                         "the app is at fault",
                         "the sample is at fault"):
                if word in blob:
                    problems.append("the %s receipt blames the "
                                    "application: %r" % (name, word))
            # Every SUSPECT must name what to CHECK, or a reader cannot
            # act on it.
            for s in receipt["suspects"]:
                if not s.get("check"):
                    problems.append("the %s suspect %r names no check"
                                    % (name, s.get("cause")))
                if not s.get("detail"):
                    problems.append("the %s suspect %r has no detail"
                                    % (name, s.get("cause")))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if problems:
        return False, "; ".join(problems)
    print("no receipt blames the application, and every suspect names "
          "a check")
    return True, ("the verdict is about the environment: every suspect "
                  "names a cause and the registry key to check")


def check_the_precheck_handles_missing_input():
    """A missing display, a missing prefix and a broken registry file
    must produce a receipt, not a traceback.

    And the verdict must be UNVERIFIED, not READY: a pre-check that
    could not look is not a pre-check that passed.
    """
    problems = []
    tmp = tempfile.mkdtemp(prefix="g4-dtopo-fix-", dir=SCRATCH)
    try:
        # no display at all
        r = dtp.precheck(display="", prefix=REAL_PREFIX)
        if r["verdict"] != "UNVERIFIED":
            problems.append("with no DISPLAY the verdict was %r, not "
                            "UNVERIFIED" % r["verdict"])
        if r["ok"]:
            problems.append("with no DISPLAY the receipt claimed ok")
        if not r["reasons"]:
            problems.append("with no DISPLAY the receipt gave no reason")

        # a display that does not exist
        r = dtp.precheck(display=":987", prefix=REAL_PREFIX)
        if r["verdict"] != "UNVERIFIED":
            problems.append("with a dead DISPLAY the verdict was %r"
                            % r["verdict"])

        # a prefix that does not exist
        r = dtp.precheck(display=":99", prefix=os.path.join(tmp, "nope"))
        if r["verdict"] != "UNVERIFIED":
            problems.append("with a missing prefix the verdict was %r"
                            % r["verdict"])
        if not r["reasons"]:
            problems.append("with a missing prefix the receipt gave no "
                            "reason")

        # a registry file that is not a registry file at all
        pfx = os.path.join(tmp, "junk")
        os.makedirs(pfx)
        with open(os.path.join(pfx, "user.reg"), "w") as fh:
            fh.write("this is not a registry file\n")
        with open(os.path.join(pfx, "system.reg"), "w") as fh:
            fh.write("\x00\x01binary garbage\n")
        with open(os.path.join(pfx, "userdef.reg"), "w") as fh:
            fh.write("")
        r = dtp.precheck(display=":99", prefix=pfx)
        if r["verdict"] != "UNVERIFIED":
            problems.append("with a junk registry the verdict was %r"
                            % r["verdict"])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if problems:
        return False, "; ".join(problems)
    print("a missing display, a missing prefix and a junk registry all "
          "produced UNVERIFIED receipts and no traceback")
    return True, ("missing input is handled: every case produced an "
                  "UNVERIFIED receipt and no traceback")


def check_the_precheck_does_not_mutate_anything():
    """A pre-check that CHANGES the environment is not a pre-check.

    The prefix and the X server must be exactly as they were.
    """
    def _digest(path):
        import hashlib
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            h.update(fh.read())
        return h.hexdigest()

    files = [os.path.join(REAL_PREFIX, n)
             for n in ("user.reg", "system.reg", "userdef.reg")]
    files = [f for f in files if os.path.exists(f)]
    if not files:
        return False, "the prefix %r has no registry files to check" \
            % REAL_PREFIX
    before = {f: (_digest(f), os.path.getmtime(f)) for f in files}
    display = _live_display()
    if display is None:
        return False, "no X display answered, so nothing could be checked"
    dtp.precheck(display=display, prefix=REAL_PREFIX)
    after = {f: (_digest(f), os.path.getmtime(f)) for f in files}
    changed = [f for f in files if before[f] != after[f]]
    if changed:
        return False, ("the pre-check CHANGED %s" % ", ".join(changed))
    print("the prefix's registry files were not touched")
    return True, ("the pre-check read the prefix and changed nothing: "
                  "%d registry files are byte-identical" % len(files))


def check_checks_have_teeth():
    """Each check FAILS when the property it claims is removed.

    Four teeth, four different defects:
      T1 -- the cause-(a) detection is removed, so a prefix with NO
            virtual desktop would be reported READY.
      T2 -- the cause-(b) detection is removed, so a registry cache
            that disagrees with the X server would be reported READY.
      T3 -- the cause-(c) detection is removed, so a 32-bit DEVMODE on
            a server with no ARGB visual would be reported READY.
      T4 -- the "the registry wins" rule is removed, so the receipt
            would report the X server's resolution even when the
            registry disagrees -- which is exactly the claim P37
            forbids.
    """
    results = []
    problems = []
    src = _read("display_topology_precheck.py")

    # -- T1: the no-virtual-desktop cause -----------------------------
    no_a = src.replace(
        'if not vd.get("configured"):',
        'if False:')
    snippet_t1 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import display_topology_precheck as dtp

# A prefix with NO virtual desktop must be reported as a suspect.
import os, tempfile, shutil
tmp = tempfile.mkdtemp(prefix="t1-")
try:
    pfx = os.path.join(tmp, "p")
    os.makedirs(pfx)
    open(os.path.join(pfx, "user.reg"), "w").write("")
    open(os.path.join(pfx, "system.reg"), "w").write(
        "[System\\CurrentControlSet] 1\n#time=1\n")
    open(os.path.join(pfx, "userdef.reg"), "w").write("")
    r = dtp.precheck(display=os.environ.get("W11_DISPLAY", ":99"),
                      prefix=pfx)
    causes = [s["cause"] for s in r["suspects"]]
    if "no-virtual-desktop" in causes:
        print("NOT DETECTED the missing virtual desktop was still caught")
        sys.exit(1)
    print("DETECTED", causes)
    sys.exit(0)
finally:
    shutil.rmtree(tmp, ignore_errors=True)
'''
    _control(snippet_t1)
    rc, out = _run_in({"display_topology_precheck": no_a}, snippet_t1)
    if rc == 2:
        results.append("T1 REFUSED (the mutation did not apply)")
        problems.append("T1 could not be planted")
    elif rc != 0:
        results.append("T1 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T1 did not fire")
    else:
        results.append("T1 fired: the missing virtual desktop went "
                       "unreported")

    # -- T2: the registry/X disagreement ------------------------------
    no_b = src.replace(
        'if reg_w and x_w and (reg_w != x_w or reg_h != x_h):',
        'if False:')
    snippet_t2 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import display_topology_precheck as dtp

import os, struct, tempfile, shutil
tmp = tempfile.mkdtemp(prefix="t2-")
try:
    pfx = os.path.join(tmp, "p")
    os.makedirs(pfx)
    rect = struct.pack("<4i", 0, 0, 999, 777)
    open(os.path.join(pfx, "user.reg"), "w").write(
        "[Software\\Wine\\Explorer] 1\n#time=1\n"
        "\"Desktop\"=\"Default\"\n\n"
        "[Software\\Wine\\Explorer\\Desktops] 1\n#time=1\n"
        "\"Default\"=\"1280x900\"\n")
    open(os.path.join(pfx, "system.reg"), "w").write(
        "[System\\CurrentControlSet] 1\n#time=1\n"
        "[System\\CurrentControlSet\\Enum\\DISPLAY\\"
        "Default_Monitor\\0000&0000\\Properties\\"
        "{233a9ef3-afc4-4abd-b564-c32f21f1535b}\\0004] 1\n#time=1\n"
        "@=hex(ffff1003):%s\n"
        % ",".join("%02x" % b for b in rect))
    open(os.path.join(pfx, "userdef.reg"), "w").write("")
    r = dtp.precheck(display=os.environ.get("W11_DISPLAY", ":99"),
                      prefix=pfx)
    causes = [s["cause"] for s in r["suspects"]]
    if "registry-cache-disagrees-with-the-x-server" in causes:
        print("NOT DETECTED the disagreement was still caught")
        sys.exit(1)
    print("DETECTED", causes)
    sys.exit(0)
finally:
    shutil.rmtree(tmp, ignore_errors=True)
'''
    _control(snippet_t2)
    rc, out = _run_in({"display_topology_precheck": no_b}, snippet_t2)
    if rc == 2:
        results.append("T2 REFUSED (the mutation did not apply)")
        problems.append("T2 could not be planted")
    elif rc != 0:
        results.append("T2 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T2 did not fire")
    else:
        results.append("T2 fired: the registry/X disagreement went "
                       "unreported")

    # -- T3: the 32-bit DEVMODE cause ---------------------------------
    no_c = src.replace(
        'if devmode_bpp == 32 and not x["has_argb_visual"]:',
        'if False:')
    snippet_t3 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import display_topology_precheck as dtp

import os, struct, tempfile, shutil
tmp = tempfile.mkdtemp(prefix="t3-")
try:
    pfx = os.path.join(tmp, "p")
    os.makedirs(pfx)
    blob = bytearray(220)
    struct.pack_into("<I", blob, 0x2C, 1280)
    struct.pack_into("<I", blob, 0x30, 900)
    struct.pack_into("<I", blob, 0x44, 32)
    struct.pack_into("<I", blob, 0x54, 60)
    open(os.path.join(pfx, "user.reg"), "w").write(
        "[Software\\Wine\\Explorer] 1\n#time=1\n"
        "\"Desktop\"=\"Default\"\n\n"
        "[Software\\Wine\\Explorer\\Desktops] 1\n#time=1\n"
        "\"Default\"=\"1280x900\"\n")
    open(os.path.join(pfx, "system.reg"), "w").write(
        "[System\\CurrentControlSet] 1\n#time=1\n"
        "[System\\CurrentControlSet\\Control\\Video\\"
        "{11111111-2222-3333-4444-555555555555}\\0000] 1\n#time=1\n"
        "\"Current\"=hex(ffff0000):%s\n"
        % ",".join("%02x" % b for b in blob))
    open(os.path.join(pfx, "userdef.reg"), "w").write("")
    r = dtp.precheck(display=os.environ.get("W11_DISPLAY", ":99"),
                      prefix=pfx)
    causes = [s["cause"] for s in r["suspects"]]
    if "32-bit-devmode-without-an-argb-visual" in causes:
        print("NOT DETECTED the 32-bit DEVMODE was still caught")
        sys.exit(1)
    print("DETECTED", causes)
    sys.exit(0)
finally:
    shutil.rmtree(tmp, ignore_errors=True)
'''
    _control(snippet_t3)
    rc, out = _run_in({"display_topology_precheck": no_c}, snippet_t3)
    if rc == 2:
        results.append("T3 REFUSED (the mutation did not apply)")
        problems.append("T3 could not be planted")
    elif rc != 0:
        results.append("T3 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T3 did not fire")
    else:
        results.append("T3 fired: the 32-bit DEVMODE went unreported")

    # -- T4: "the registry wins" --------------------------------------
    # The rule P37 states: a resolution claim must say where it came
    # from, and the registry beats the X server.  Removing the
    # registry-wins branch makes the receipt report the X server's
    # size even when the registry says something else.
    no_registry_wins = src.replace(
        'if reg_w and x_w:\n'
        '        receipt["facts"]["authoritative_resolution"] = {\n'
        '            "width": reg_w, "height": reg_h,\n'
        '            "source": "the registry (it beats the X server)",\n'
        '        }',
        'if False:\n'
        '        receipt["facts"]["authoritative_resolution"] = {\n'
        '            "width": reg_w, "height": reg_h,\n'
        '            "source": "the registry (it beats the X server)",\n'
        '        }')
    snippet_t4 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import display_topology_precheck as dtp

import os, struct, tempfile, shutil
tmp = tempfile.mkdtemp(prefix="t4-")
try:
    pfx = os.path.join(tmp, "p")
    os.makedirs(pfx)
    rect = struct.pack("<4i", 0, 0, 999, 777)
    open(os.path.join(pfx, "user.reg"), "w").write(
        "[Software\\Wine\\Explorer] 1\n#time=1\n"
        "\"Desktop\"=\"Default\"\n\n"
        "[Software\\Wine\\Explorer\\Desktops] 1\n#time=1\n"
        "\"Default\"=\"1280x900\"\n")
    open(os.path.join(pfx, "system.reg"), "w").write(
        "[System\\CurrentControlSet] 1\n#time=1\n"
        "[System\\CurrentControlSet\\Enum\\DISPLAY\\"
        "Default_Monitor\\0000&0000\\Properties\\"
        "{233a9ef3-afc4-4abd-b564-c32f21f1535b}\\0004] 1\n#time=1\n"
        "@=hex(ffff1003):%s\n"
        % ",".join("%02x" % b for b in rect))
    open(os.path.join(pfx, "userdef.reg"), "w").write("")
    r = dtp.precheck(display=os.environ.get("W11_DISPLAY", ":99"),
                      prefix=pfx)
    auth = r["facts"].get("authoritative_resolution") or {}
    # The registry says 999x777; the X server says something else.
    # The authoritative resolution MUST be the registry's 999x777.
    if auth.get("width") == 999 and auth.get("height") == 777:
        print("NOT DETECTED the registry still won")
        sys.exit(1)
    print("DETECTED the authoritative resolution is", auth)
    sys.exit(0)
finally:
    shutil.rmtree(tmp, ignore_errors=True)
'''
    _control(snippet_t4)
    rc, out = _run_in({"display_topology_precheck": no_registry_wins},
                       snippet_t4)
    if rc == 2:
        results.append("T4 REFUSED (the mutation did not apply)")
        problems.append("T4 could not be planted")
    elif rc != 0:
        results.append("T4 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T4 did not fire")
    else:
        results.append("T4 fired: the X server's resolution was "
                       "reported instead of the registry's")

    print("\n".join(results))
    if problems:
        return False, "; ".join(problems)
    print("all 4 teeth fired, each for its own reason")
    return True, "all 4 teeth fired, each for its own reason"


def register(item):
    item("g4.displaytopology.the.precheck.measures.the.live.topology",
         "G4 dynamic analysis",
         "the display-topology pre-check measures the live X server and "
         "the live wine prefix, and names the source of every resolution",
         check_the_precheck_measures_the_real_topology)
    item("g4.displaytopology.each.known.cause.is.detected",
         "G4 dynamic analysis",
         "each of the three documented causes (no virtual desktop, a "
         "stale registry cache, a 32-bit DEVMODE with no ARGB visual) is "
         "detected",
         check_the_precheck_detects_each_known_cause)
    item("g4.displaytopology.the.verdict.never.blames.the.app",
         "G4 dynamic analysis",
         "the verdict is about the environment, and every suspect names "
         "what to check",
         check_the_precheck_never_blames_the_app)
    item("g4.displaytopology.missing.input.is.handled",
         "G4 dynamic analysis",
         "a missing display, a missing prefix and a junk registry give "
         "an UNVERIFIED receipt and no traceback",
         check_the_precheck_handles_missing_input)
    item("g4.displaytopology.the.precheck.changes.nothing",
         "G4 dynamic analysis",
         "the pre-check reads the environment and changes nothing",
         check_the_precheck_does_not_mutate_anything)
    item("g4.displaytopology.checks.have.teeth",
         "G4 dynamic analysis",
         "each display-topology check fails when the property it claims "
         "is removed",
         check_checks_have_teeth)
