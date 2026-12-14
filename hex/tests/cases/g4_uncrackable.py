"""G4 -- the UnCrackable L1 dynamic proof: the parts that do not need a device.

The v13.1 gate ("the captured plaintext must equal the secret that round 4
derived statically, and the captured key must equal the key string in the
DEX") needs the emulator.  These items lock in everything around it that
does NOT, so a regression in the harness cannot hide behind a working
emulator:

  * the STATIC derivation is reproducible on the host, independently of
    anything measured in the guest -- this is what the dynamic capture is
    compared against, so it has to be right;
  * the app's classes.dex on disk is byte-identical to the APK's -- the
    proof runs the ORIGINAL bytecode, not a recompilation;
  * the agent obeys the rules that were learned the hard way:
      - no I/O inside a hook (the recursion bug that starved the driver),
      - one export enumeration, not one per symbol (the 25 s load budget),
      - an explicit Interceptor.flush(),
      - the GENERAL EVP_Cipher* names, not the EVP_Decrypt* names (the
        AndroidOpenSSL provider uses the general names for ECB);
  * the driver names the JCE provider, so the capture point can be chosen
    from evidence rather than from a guess.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import expect, have, need, run, sample, work

U = sample("round4", "uncrackable")
AGENT = os.path.join(U, "agent_l1.js")
DRIVER = os.path.join(U, "Driver.java")
DRIVER_PY = os.path.join(U, "g4_frida_gadget.py")
DECRYPT = os.path.join(U, "decrypt_l1_secret.py")
APK = os.path.join(U, "UnCrackable-Level1.apk")
EXTRACTED = os.path.join(U, "L1-extract", "classes.dex")
BUILD_JSON = os.path.join(U, "build.json")

KEY_HEX = "8d127684cbc37c17616d806cf50473cc"
SECRET = "I want to believe"


def register(item):
    item("g4.l1.static.derivation", "G4 dynamic analysis",
         "the static AES derivation reproduces the secret and the key",
         static_derivation)
    item("g4.l1.app.dex.unmodified", "G4 dynamic analysis",
         "the classes.dex the proof runs is byte-identical to the APK's",
         app_dex_unmodified)
    item("g4.l1.agent.rules", "G4 dynamic analysis",
         "the agent obeys the rules the G4 run taught (no I/O in hooks, "
         "one export pass, an explicit flush, the general EVP_Cipher names)",
         agent_rules)
    item("g4.l1.driver.names.provider", "G4 dynamic analysis",
         "the driver reports the JCE provider, so the capture point is "
         "chosen from evidence",
         driver_names_provider)
    item("g4.l1.harness.gate", "G4 dynamic analysis",
         "the host driver compares the capture against the STATIC derivation",
         harness_gate)


def static_derivation():
    if not have(DECRYPT):
        return False, "missing %s" % DECRYPT
    rc, out = run([sys.executable, DECRYPT], timeout=600)
    lines = ["$ python3 decrypt_l1_secret.py", "rc=%d" % rc,
             "--- output ---"] + out.strip().split("\n")[-30:]
    problems = []
    if rc != 0:
        problems.append("rc=%d" % rc)
    if KEY_HEX not in out:
        problems.append("the key %s is not in the output" % KEY_HEX)
    if SECRET not in out:
        problems.append("the secret %r is not in the output" % SECRET)
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def app_dex_unmodified():
    if not have(APK, EXTRACTED, BUILD_JSON):
        return False, "missing the APK, the extracted dex or build.json"
    import hashlib
    import zipfile
    with zipfile.ZipFile(APK) as z:
        in_apk = z.read("classes.dex")
    with open(EXTRACTED, "rb") as fh:
        on_disk = fh.read()
    h_apk = hashlib.sha256(in_apk).hexdigest()
    h_disk = hashlib.sha256(on_disk).hexdigest()
    build = json.load(open(BUILD_JSON))
    lines = ["sha256 in the APK    : %s" % h_apk,
             "sha256 on disk      : %s" % h_disk,
             "build.json records  : %s" % build.get("app_classes_dex_sha256_staged"),
             "bytes: apk=%d disk=%d" % (len(in_apk), len(on_disk))]
    problems = []
    if h_apk != h_disk:
        problems.append("the extracted dex is NOT the APK's dex")
    if build.get("app_classes_dex_sha256_staged") != h_apk:
        problems.append("build.json disagrees with the APK")
    if build.get("app_dex_unmodified") is not True:
        problems.append("build.json does not assert app_dex_unmodified")
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def _agent_js():
    return open(AGENT).read() if os.path.exists(AGENT) else ""


def _strip_js_comments(js):
    js = re.sub(r"/\*.*?\*/", "", js, flags=re.S)
    js = re.sub(r"(?m)//.*$", "", js)
    return js


def agent_rules():
    if not have(AGENT):
        return False, "missing %s" % AGENT
    raw = _agent_js()
    code = _strip_js_comments(raw)
    lines = []

    problems = []

    # 1. no file I/O inside a hook callback.
    #    Find the hook callbacks and check they do not call File/logLine.
    hook_bodies = []
    for m in re.finditer(r"onEnter\s*\(\s*args\s*\)\s*\{", code):
        start = m.end()
        depth = 1
        i = start
        while i < len(code) and depth:
            if code[i] == "{":
                depth += 1
            elif code[i] == "}":
                depth -= 1
            i += 1
        hook_bodies.append(code[start:i])
    lines.append("hook callbacks found: %d" % len(hook_bodies))
    if not hook_bodies:
        problems.append("no hook callback was found -- the agent may be "
                        "unhooked")
    for idx, body in enumerate(hook_bodies):
        for bad in ("new File(", "logLine(", ".write(", "dumpCapture("):
            if bad in body:
                problems.append("hook #%d performs I/O (%s) -- this is the "
                                "recursion bug that starved the driver"
                                % (idx, bad))
    lines.append("I/O inside hooks: %s"
                 % ("none" if not problems else "FOUND"))

    # 2. one export enumeration per MODULE, not one per symbol.
    #    libcrypto exports 2145 symbols; resolving them once per hooked
    #    symbol does not fit in frida's ~25 s script-load budget on this
    #    guest.  The rule is that enumerateExports() appears ONCE in the
    #    source and is executed once per module, not once per symbol.
    n_enum = len(re.findall(r"enumerateExports\s*\(", code))
    lines.append("enumerateExports() call sites: %d" % n_enum)
    if n_enum == 0:
        problems.append("the agent never enumerates exports")
    if n_enum > 3:
        problems.append("%d enumerateExports() call sites -- one export "
                        "pass per module is required for the 25 s "
                        "script-load budget" % n_enum)
    # the enumeration must not sit inside the inner per-export loop
    for m in re.finditer(r"for\s*\([^)]*\bexps\.length[^)]*\)\s*\{", code):
        start = m.end()
        depth = 1
        i = start
        while i < len(code) and depth:
            if code[i] == "{":
                depth += 1
            elif code[i] == "}":
                depth -= 1
            i += 1
        body = code[start:i]
        if "enumerateExports" in body:
            problems.append("enumerateExports() is called inside the loop "
                            "over the exports -- it must be called ONCE per "
                            "module")
            break

    # 3. an explicit flush.
    if "Interceptor.flush" not in code:
        problems.append("the agent never calls Interceptor.flush() -- the "
                        "hooks may not be applied when the app calls them")
    lines.append("Interceptor.flush present: %s"
                 % ("Interceptor.flush" in code))

    # 4. the GENERAL EVP_Cipher names.
    general = [n for n in ("EVP_CipherInit_ex", "EVP_CipherUpdate",
                            "EVP_CipherFinal_ex") if n in code]
    lines.append("general EVP_Cipher* hooked: %s" % general)
    if not general:
        problems.append("the agent hooks none of EVP_CipherInit_ex / "
                        "EVP_CipherUpdate / EVP_CipherFinal_ex -- the "
                        "AndroidOpenSSL provider uses the GENERAL names "
                        "for ECB, not the EVP_Decrypt* ones")

    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def driver_names_provider():
    if not have(DRIVER):
        return False, "missing %s" % DRIVER
    src = open(DRIVER).read()
    lines = ["the driver must name the JCE provider so the capture point "
             "is chosen from evidence"]
    problems = []
    if "getProvider" not in src:
        problems.append("the driver never calls Cipher.getProvider()")
    if "getInstance" not in src:
        problems.append("the driver never constructs a Cipher")
    # the handshake is what keeps the app from outrunning the hooks
    if "GO_FILE" not in src or "GO" not in src:
        problems.append("the driver has no GO-file handshake")
    for p in problems:
        lines.append("VIOLATION: %s" % p)
    lines.append("problems: %s" % (problems or "none"))
    return (not problems), "\n".join(lines)


def harness_gate():
    if not have(DRIVER_PY):
        return False, "missing %s" % DRIVER_PY
    src = open(DRIVER_PY).read()
    lines = []
    problems = []
    if "def static_secret" not in src:
        problems.append("the harness does not recompute the static secret")
    else:
        lines.append("the harness recomputes the static secret on the host")
    if "KEY_HEX" not in src:
        problems.append("the harness does not know the expected key")
    if "MATCH" not in src or "MISMATCH" not in src:
        problems.append("the harness does not compare and report")
    if "GATE" not in src:
        problems.append("the harness prints no GATE verdict")
    # the gate must be BOTH conditions, not one
    if "key_ok and pt_ok" not in src:
        problems.append("the gate is not 'key AND plaintext'")
    for p in problems:
        lines.append("VIOLATION: %s" % p)
    lines.append("problems: %s" % (problems or "none"))
    return (not problems), "\n".join(lines)
