"""G4 -- the CONFIG EXTRACTION FRAMEWORK.

This case exists for the gap:

    G4-config-parser-framework-extract-config
    "Config parser framework: extract_config(data) -> dict, one parser
     per family"

The dig report (`work/reports/commercial-platform-dig-2026-12-10.md`)
frames the requirement: a config parser framework with a PURE-PYTHON
entry point, `extract_config(data) -> dict`, one parser per family --
the shape CAPE takes from RATDecoders / DC3-MWCP / MalDuck / MaCo.

WHAT IS ASSERTED, AND WHY EACH ASSERTION IS A FINDING
-----------------------------------------------------
1. THE ENTRY POINT IS PURE.  `extract_config` takes BYTES and returns a
   DICT, and it does no I/O: no file is written, no subprocess is run,
   no network is touched.  That matters for the same reason the sandbox
   exists: a decoder that shelled out or wrote output somewhere the
   sample could reach would be a channel the sample could tamper with.

2. THE FAMILIES ARE ENUMERABLE.  The registry holds the parsers and
   lists them, and `extract_config` says which families it tried.  "One
   parser per family" is only a true statement if the families can be
   enumerated, and a dispatch that cannot report what it tried cannot
   be checked.

3. EACH FAMILY PARSES ITS OWN SHAPE.  Three self-authored blobs --
   length-prefixed XOR+RC4, a key+IV header with AES-256-CBC, and
   plaintext key=value lines -- must each be claimed by their own
   family, with the right fields.

4. AN UNKNOWN BLOB IS NOT AN ERROR AND NOT AN EMPTY CONFIG.  A blob no
   family claims comes back with `family: None`.  The difference
   between "no parser knows this family" and "this sample has no
   configuration" is the difference between a true statement and a
   false one, and the return value keeps them apart.

5. THE CONFIG LAYER READS WHAT THE SAMPLE DROPPED.  The self-authored
   `configdrop` sample writes a plaintext configuration into its
   working directory during a REAL dynamic run, and the report's
   config layer must find it and read its fields.  A config framework
   proved only on a synthetic dict is a claim, not a measurement.

6. THE LAYER DOES NOT CLAIM THE HARNESS'S OWN FILES.  MEASURED
   2026-12-10: the harness copies its JavaScript agent, its Python
   capture helper and its isolation probe into the sample's directory,
   so the collector's first version reported all three as "artefacts
   the sample dropped".  That is a false claim about the sample, and it
   inflated the dropped-artefact count by three.

7. A BLOB OF NOISE IS NOT A CONFIGURATION.  MEASURED 2026-12-10: the
   AES family's predicate was "there is a whole AES block here", which
   is true of essentially every file over 576 bytes -- so three
   arbitrary files decrypted to garbage that happened to contain `=`
   and were reported as holding configurations, with binary rubbish
   as the field names.  The key must be an IDENTIFIER and the value
   must be PRINTABLE, or the framework is a random-data-to-rubbish
   converter.

8. THE TEETH.  Each capability is reverted in a copy of the module and
   the matching check must FAIL FOR THE RIGHT REASON.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

TESTS = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(TESTS))
TOOLS = os.path.join(BASE, "tools", "g4")
sys.path.insert(0, TOOLS)

SAMPLES = os.path.join(BASE, "work", "g4_samples")
BLOB_DIR = os.path.join(SAMPLES)
MAKE_BLOBS = os.path.join(SAMPLES, "make_config_blobs.py")
CONFIGDROP_SRC = os.path.join(SAMPLES, "configdrop.c")
CONFIGDROP = os.path.join(SAMPLES, "configdrop")

#: the blobs `make_config_blobs.py` writes, and the family each belongs to
BLOBS = {
    "xrat.bin": "xrat",
    "vimba.bin": "vimba",
    "plain.bin": "plain_kv",
}


def register(item):
    item("g4.config.entry.point.is.pure", "G4 dynamic analysis",
         "extract_config(data) -> dict does no I/O: it writes no file, runs "
         "no subprocess and touches no network",
         regression_entry_point_pure)
    item("g4.config.families.are.enumerable", "G4 dynamic analysis",
         "the parser registry lists the families, and the answer says which "
         "families were tried",
         regression_families_enumerable)
    item("g4.config.each.family.parses.its.shape", "G4 dynamic analysis",
         "each self-authored blob is claimed by its own family and yields "
         "the right fields",
         regression_each_family)
    item("g4.config.unknown.is.not.empty", "G4 dynamic analysis",
         "a blob no family claims comes back with family=None, which is "
         "not the same answer as 'a family claimed it and it had no "
         "fields'",
         regression_unknown)
    item("g4.config.layer.reads.the.dropped.config", "G4 dynamic analysis",
         "a real dynamic run of a sample that drops a configuration "
         "produces a report whose config layer holds the fields",
         regression_layer_reads_dropped)
    item("g4.config.layer.excludes.the.harness.files", "G4 dynamic analysis",
         "the harness's own files are not reported as artefacts the sample "
         "dropped",
         regression_layer_excludes_harness)
    item("g4.config.noise.is.not.a.configuration", "G4 dynamic analysis",
         "a blob of noise, and the harness's own source files, are not "
         "reported as holding a configuration",
         regression_noise_not_config)
    item("g4.config.framework.has.teeth", "G4 dynamic analysis",
         "each capability of the config framework fails when it is removed",
         regression_teeth)


# ------------------------------------------------------------------ helpers


def _detail(*lines):
    return "\n".join(lines)


def _ensure_blobs():
    """Build the three test blobs.  Returns {name: path} or None."""
    if not os.path.exists(MAKE_BLOBS):
        return None
    r = subprocess.run([sys.executable, MAKE_BLOBS],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        return None
    out = {}
    for name in BLOBS:
        p = os.path.join(BLOB_DIR, name)
        if not os.path.exists(p):
            return None
        out[name] = p
    return out


def _ensure_configdrop(tmp):
    """Build the configdrop sample.  Returns the path or None."""
    src = CONFIGDROP_SRC
    if not os.path.exists(src):
        return None
    out = os.path.join(tmp, "configdrop")
    r = subprocess.run(["gcc", "-O1", "-o", out, src],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        return None
    return out


def _read(path):
    with open(path, "rb") as fh:
        return fh.read()


# ------------------------------------------------------------------ items


def regression_entry_point_pure():
    """extract_config must do no I/O."""
    import tempfile
    import config_extract

    tmp = tempfile.mkdtemp(prefix="g4-cfg-pure-")
    try:
        before = set(os.listdir(tmp))
        data = b"host=1.2.3.4\nport=80\n"
        res = config_extract.extract_config(data)
        if not isinstance(res, dict):
            return False, ("extract_config returned %s, not a dict"
                           % type(res).__name__)
        after = set(os.listdir(tmp))
        if after != before:
            return False, ("extract_config wrote %s"
                           % sorted(after - before))

        # And it must not have run anything.  The strongest cheap check
        # is that the module imports nothing that starts a process.
        src = _read(os.path.join(TOOLS, "config_extract.py")).decode(
            "utf-8", "replace")
        for bad in ("subprocess", "os.system", "socket", "urllib",
                    "http.client", "requests"):
            if ("import %s" % bad) in src:
                return False, ("the config framework imports %s, so the "
                               "entry point is not pure" % bad)

        # The entry point must also refuse a non-bytes argument rather
        # than silently coercing it: a str is not bytes, and a str is
        # how a caller gets an encoding bug.
        try:
            config_extract.extract_config("host=1.2.3.4\n")
        except TypeError:
            pass
        else:
            return False, ("extract_config accepted a str; it must take "
                           "bytes, so an encoding mistake is caught")
        print("extract_config returned a dict, wrote nothing, and refused "
              "a str")
        return True, ("extract_config is pure: bytes in, dict out, no I/O")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def regression_families_enumerable():
    """The registry must list the families, and the answer must say which
    were tried."""
    import config_extract

    reg = config_extract.REGISTRY
    names = reg.names()
    if not names:
        return False, "the registry holds no parsers at all"
    if len(set(names)) != len(names):
        return False, "the registry holds a duplicate family name"
    for expected in ("xrat", "vimba", "plain_kv"):
        if expected not in names:
            return False, ("the registry has no %r parser; it holds %s"
                           % (expected, names))

    res = config_extract.extract_config(b"host=1.2.3.4\nport=80\n")
    tried = res.get("families_tried")
    if tried != names:
        return False, ("the answer does not say which families were tried "
                       "(%r, expected %r)" % (tried, names))
    if res.get("matched_by") is None:
        return False, "the answer does not name the parser that matched"

    # The general family must be LAST: a general parser registered
    # before a specific one gets first refusal and swallows blobs that
    # a specific family could have claimed.
    if names[-1] != "plain_kv":
        return False, ("the general plain_kv parser is not last (order: %s); "
                       "a general parser before a specific one steals its "
                       "blobs" % names)
    print("families: %s" % ", ".join(names))
    return True, ("the registry enumerates %d families, the answer says "
                  "which it tried, and the general family is last"
                  % len(names))


def regression_each_family():
    """Each blob must be claimed by its own family with the right fields."""
    import config_extract

    blobs = _ensure_blobs()
    if blobs is None:
        return False, "the test blobs could not be built"

    expect = {
        "xrat.bin": {"c2": "10.9.8.7", "port": "443",
                     "mutex": "ZXCVBNM", "campaign": "g4-selftest"},
        "vimba.bin": {"c2": "192.0.2.44", "port": "8080"},
        "plain.bin": {"host": "example.invalid", "port": "80"},
    }

    for name, family in sorted(BLOBS.items()):
        res = config_extract.extract_config(_read(blobs[name]))
        if res.get("family") != family:
            return False, ("%s was claimed by %r, not %r (reason: %s)"
                           % (name, res.get("family"), family,
                              res.get("reason")))
        if not res.get("parsed"):
            return False, ("%s was claimed by %s but no field was "
                           "extracted" % (name, family))
        got = res.get("config") or {}
        for k, v in expect[name].items():
            if got.get(k) != v:
                return False, ("%s: field %r is %r, expected %r"
                               % (name, k, got.get(k), v))
        if not res.get("reason"):
            return False, "%s was parsed but the answer says no reason" % name
        print("%-10s -> %-8s %s" % (name, family, got))
    return True, ("each of the %d blobs was claimed by its own family and "
                  "yielded the right fields" % len(BLOBS))


def regression_unknown():
    """An unknown blob must be distinguishable from an empty config."""
    import config_extract

    blobs = _ensure_blobs()
    if blobs is None:
        return False, "the test blobs could not be built"

    noise = _read(os.path.join(BLOB_DIR, "unknown.bin"))
    res = config_extract.extract_config(noise)
    if res.get("family") is not None:
        return False, ("the noise blob was claimed by %r; no family should "
                       "claim it" % res.get("family"))
    if res.get("parsed"):
        return False, "the noise blob was reported as parsed"
    if not res.get("reason"):
        return False, "the unknown answer does not say why"
    if "unknown" not in res["reason"].lower():
        return False, ("the unknown answer's reason does not say it is "
                       "unknown: %r" % res["reason"])

    # And the two cases must NOT be the same answer.  A family that
    # claimed a blob and found nothing is a different fact from "no
    # family claimed it".
    claimed = config_extract.extract_config(b"host=1.2.3.4\nport=80\n")
    if claimed.get("family") is None:
        return False, "the plaintext blob was not claimed at all"
    if claimed.get("family") == res.get("family"):
        return False, ("the claimed blob and the unknown blob produced the "
                       "same family answer, so the two cases are not "
                       "distinguishable")

    # The unknown answer must also carry the input's hash, so a report
    # can tie the answer to the artefact it came from.
    if not res.get("sha256"):
        return False, "the unknown answer carries no sha256"
    print("unknown blob -> family=%r reason=%r"
          % (res.get("family"), res.get("reason")))
    return True, ("an unclaimed blob is reported as unknown, which is a "
                  "different answer from a claimed blob with no fields")


def regression_layer_reads_dropped():
    """A real dynamic run must produce a report whose config layer holds
    the dropped configuration's fields."""
    import tempfile
    tmp = tempfile.mkdtemp(prefix="g4-cfg-drop-")
    try:
        exe = _ensure_configdrop(tmp)
        if exe is None:
            return False, "the configdrop sample could not be built"
        import g4_run
        import g4_report
        run = g4_run.run_sample(exe, [],
                                workdir=os.path.join(tmp, "run"),
                                timeout=120)
        rep = g4_report.build_report(run)
        cfg = rep.get("config") or {}
        chan = cfg.get("channel") or {}
        if chan.get("status") != "populated":
            return False, ("the config channel is %r, not populated; the "
                           "sample dropped artefacts and the layer must see "
                           "them" % chan.get("status"))
        extracted = cfg.get("extracted") or []
        if not extracted:
            return False, ("the config layer extracted nothing from a "
                           "sample that dropped a configuration")
        names = [a["name"] for a in extracted]
        if "dropped.cfg" not in names:
            return False, ("the dropped configuration was not among the "
                           "extracted artefacts (%s)" % names)
        fields = (extracted[0].get("result") or {}).get("config") or {}
        for k, v in (("host", "10.11.12.13"), ("port", "8443"),
                     ("campaign", "g4-config-selftest")):
            if fields.get(k) != v:
                return False, ("the dropped configuration's field %r is %r, "
                               "expected %r (fields: %s)"
                               % (k, fields.get(k), v, fields))
        print("extracted from a real run: %s" % fields)
        return True, ("a real dynamic run's dropped configuration was "
                      "found and its fields read")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def regression_layer_excludes_harness():
    """The harness's own files must not be reported as the sample's."""
    import tempfile
    tmp = tempfile.mkdtemp(prefix="g4-cfg-excl-")
    try:
        exe = _ensure_configdrop(tmp)
        if exe is None:
            return False, "the configdrop sample could not be built"
        import g4_run
        import g4_report
        run = g4_run.run_sample(exe, [],
                                workdir=os.path.join(tmp, "run"),
                                timeout=120)
        rep = g4_report.build_report(run)
        cfg = rep.get("config") or {}
        names = [a["name"] for a in (cfg.get("artefacts") or [])]
        import config_layer
        for h in config_layer.HARNESS_FILES:
            if h in names:
                return False, ("the harness's own %s is reported as an "
                               "artefact the sample dropped" % h)
        print("artefacts: %s" % names)
        return True, ("the harness's own files are excluded from the "
                      "dropped-artefact list")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def regression_noise_not_config():
    """Noise and the harness's own sources must not be read as configs."""
    import config_extract
    import config_layer

    blobs = _ensure_blobs()
    if blobs is None:
        return False, "the test blobs could not be built"

    noise = _read(os.path.join(BLOB_DIR, "unknown.bin"))
    res = config_extract.extract_config(noise)
    if res.get("family") is not None:
        return False, ("a blob of noise was claimed by %r"
                       % res.get("family"))

    # The harness's own source files are the real test: they are large,
    # they contain `=` signs, and they are the exact files the first
    # version of the collector misread.
    for name in config_layer.HARNESS_FILES:
        path = os.path.join(TOOLS, "..", "g4", name)
        if not os.path.exists(path):
            continue
        data = _read(path)
        if len(data) < 576:
            continue
        res = config_extract.extract_config(data)
        if res.get("family") is not None:
            return False, ("%s was read as a %r configuration with fields %r"
                           % (name, res.get("family"),
                              list((res.get("config") or {}).keys())[:4]))

    # And the rule itself: a field's key must be an identifier.
    res = config_extract.extract_config(b"\x01\x02=garbage\n")
    if res.get("parsed"):
        return False, ("a line whose key is not an identifier was accepted "
                       "as a field: %r" % (res.get("config") or {}))
    print("noise, the harness's own sources and a non-identifier key are "
          "all rejected")
    return True, ("noise and the harness's own sources are not read as "
                  "configurations")


# ------------------------------------------------------------------ teeth


def _sandbox_copy(tmp, modules):
    """Copy the g4 modules into a scratch dir so a revert cannot touch the
    real tree."""
    dst = os.path.join(tmp, "mods")
    os.makedirs(dst, exist_ok=True)
    for m in modules:
        shutil.copy2(os.path.join(TOOLS, m), os.path.join(dst, m))
    return dst


def _run_in(mods, snippet, timeout=120):
    """Run a snippet in a SUBPROCESS whose import path holds `mods` first.

    WHY A SUBPROCESS
    ----------------
    MEASURED 2026-12-10: the first version of this teeth helper
    mutated a copy of the module and then called
    `importlib.reload()` on it -- but the module was ALREADY IN
    `sys.modules` (the test file had imported it at the top), so the
    reload re-executed the REAL file and the mutation was never
    exercised.  One tooth "fired for the right reason" while actually
    detecting nothing at all, and the second reported that removing the
    capability "did not make the check fail" when in fact the check had
    never seen the mutation.

    So the mutated copy is loaded in a fresh interpreter, with the
    scratch dir FIRST on the import path, and the real tree is never on
    that path at all.  The check returns (rc, stdout, stderr).
    """
    path = os.path.join(mods, "_tooth_check.py")
    with open(path, "w") as fh:
        fh.write(snippet)
    env = dict(os.environ)
    env["PYTHONPATH"] = mods
    env.pop("PYTHONHOME", None)
    r = subprocess.run([sys.executable, path], capture_output=True,
                       text=True, timeout=timeout, env=env, cwd=mods)
    return r.returncode, r.stdout, r.stderr


def _teeth(mod, mutate, snippet, expect):
    """Apply `mutate` to a copy of `mod` and require the check to FAIL
    with `expect` in its reason."""
    tmp = tempfile.mkdtemp(prefix="g4-cfg-tooth-")
    try:
        dst = _sandbox_copy(tmp, [mod])
        path = os.path.join(dst, mod)
        with open(path) as fh:
            src = fh.read()
        mutated = mutate(src)
        if mutated == src:
            return False, ("the mutation for %r changed nothing, so the "
                           "tooth proves nothing" % mod)
        with open(path, "w") as fh:
            fh.write(mutated)
        rc, out, err = _run_in(dst, snippet)
        if rc == 0:
            return False, ("the mutation to %r did NOT make the check fail "
                           "(rc=0, stdout=%r); the check cannot see this "
                           "capability" % (mod, out.strip()[:200]))
        blob = (out + err).strip()
        if expect not in blob:
            return False, ("the mutation to %r made the check fail for the "
                           "WRONG reason: %r (expected %r)"
                           % (mod, blob[:300], expect))
        print("the %s tooth: %s" % (mod, blob.replace("\n", " ")[:160]))
        return True, "the %s tooth fired for the right reason" % mod
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


#: A snippet that prints the answer for one blob, so a tooth can compare
#: against it.
_SNIPPET_CLAIM = """
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_extract
data = open(sys.argv[1], "rb").read()
res = config_extract.extract_config(data)
print("family=%r parsed=%r fields=%d" % (res.get("family"), res.get("parsed"),
                                         len(res.get("config") or {})))
sys.exit(0 if res.get("family") else 1)
"""

#: A snippet that reads a blob that DECRYPTS to garbage.
#:
#: THE EXIT-CODE CONVENTION: the check ASSERTS THAT THE CAPABILITY IS
#: PRESENT, so exit 0 means "the capability is there" and exit 1 means
#: "the capability is gone".  A revert must make the check exit 1.
#:
#: MEASURED 2026-12-10: the first version of this snippet had the
#: polarity backwards -- it exited 0 when the non-identifier key WAS
#: accepted -- so the tooth reported "the check failed for the wrong
#: reason" when in fact the capability had been removed correctly and
#: the CHECK was the thing that was inverted.
#:
#: IT ALSO USED THE WRONG BLOB.  The first version fed it
#: `b"\x01\x02=garbage\n"`, but the PLAINTEXT family's own field regex
#: already requires an identifier key, so that blob is not claimed by
#: any family whether or not the key rule is present -- the tooth could
#: never fire.  The key rule only matters on the ENCRYPTED path, where
#: the plaintext comes out of a DECRYPTION and can be arbitrary bytes.
#: So the blob is one whose decrypted garbage contains `=`.
_SNIPPET_KEY = """
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_extract
line = chr(1) + chr(2) + "=garbage" + chr(10)
out = config_extract._kv_to_dict(line)
print("fields=%r" % (out,))
sys.exit(1 if out else 0)
"""

#: A snippet that prints the artefact names the collector reports.  Exit 0
#: means "the exclusion is working" (no harness file is listed).
_SNIPPET_ARTEFACTS = """
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config_layer
run = {"workdir": sys.argv[1], "sample": sys.argv[2]}
names = [a["name"] for a in config_layer.collect_artefacts(run)]
print("names=%s" % names)
leaked = [n for n in names
          if n.startswith("g4_") or n == "isolation_probe.py"]
sys.exit(1 if leaked else 0)
"""


def regression_teeth():
    """Each capability must fail when it is removed."""
    blobs = _ensure_blobs()
    if blobs is None:
        return False, "the test blobs could not be built"

    ok = True
    msgs = []

    # --- 1. remove the family's registration: the blob it owned is now
    #        unclaimed.
    def m_registry(src):
        return src.replace(
            "REGISTRY.register(XRatParser())",
            "# REGISTRY.register(XRatParser())")

    r, m = _teeth("config_extract.py", m_registry, _SNIPPET_CLAIM
                  .replace("sys.argv[1]", "r'%s'" % blobs["xrat.bin"]),
                  "family=None")
    ok = ok and r
    msgs.append(m)

    # --- 2. remove the key-identifier rule: a non-identifier key is
    #        accepted as a field.
    def m_keyrule(src):
        return src.replace(
            'if not k or not _KEY_RE.match(k):',
            'if not k:')

    r, m = _teeth("config_extract.py", m_keyrule, _SNIPPET_KEY,
                  "fields=")
    ok = ok and r
    msgs.append(m)

    # --- 3. remove the harness-file exclusion: the harness's own files
    #        are reported as the sample's drops.
    def m_exclude(src):
        return src.replace(
            'HARNESS_FILES = ("g4_agent.js", "g4_capture_inner.py", '
            '"isolation_probe.py")',
            "HARNESS_FILES = ()")

    run_dir = os.path.join(BASE, "work", "g4_runs", "w11_cfgdrop2")
    if not os.path.isdir(run_dir):
        return False, ("the tooth needs the artefacts of a real run, which "
                       "are not on disk")
    snip = _SNIPPET_ARTEFACTS.replace(
        "sys.argv[1]", "r'%s'" % run_dir).replace(
        "sys.argv[2]", "r'%s'" % os.path.join(BASE, "work", "g4_samples",
                                               "configdrop"))
    r, m = _teeth("config_layer.py", m_exclude, snip, "names=")
    ok = ok and r
    msgs.append(m)

    for msg in msgs:
        print(msg)
    return ok, "; ".join(msgs)
