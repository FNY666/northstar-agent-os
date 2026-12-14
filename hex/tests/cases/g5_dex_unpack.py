"""G5: DEX unpacking -- an XopProtector shell stub -> the real DEXes.

The gap (work/gaps.jsonl):

    G5-dex-unpacking-shell-stub-real-dex
    "DEX unpacking (shell stub -> real DEX)"

WHAT IS MEASURED, ON THE REAL SAMPLE
------------------------------------
The packed APK is work/samples/round4/xopprotector/newpipe-xop.apk: an
F-Droid NewPipe build protected by the platform's own open-source
packer (XopProtector, Apache-2.0).  Its root `classes.dex` is the
58,620-byte SHELL STUB (`com/yqsh/protector/shell/*`, 24 classes) and
the real business DEXes live in `assets/protector/dexes.zip`, a PDX1
AES-GCM container.

Four items:

`g5.dex_unpack.produces.the.real.dex` -- the unpack on the REAL
    sample: the key chain is walked, the container is decrypted, and
    the recovered DEXes are real business DEXes (the app's own classes,
    no shell class), valid per dexllm with no ART deviation, and NOT
    copies of the DEXes the protected APK already shipped.

`g5.dex_unpack.key.chain` -- each link of the chain is measured on its
    own: the wrap key out of `.protwrap`, the master key out of the
    RC4'd `.bitcode`, the HKDF-derived DEX key, and the PDX1
    decryption.  A wrong link must fail the chain.

`g5.dex_unpack.has.teeth` -- the V1..V5 referee has teeth.  The teeth
    are measured by feeding the SAME referee the WRONG input and
    requiring the corresponding check to FAIL -- no mutant of the
    check's own logic is involved, so a check that is unfailable is
    exposed rather than hidden:

      a corrupted DEX          -> V1 must fail
      the shell stub           -> V3 / V3b / V3c must fail
      a root DEX of the APK    -> V4 must fail
      the shell DEX            -> V5 must fail
      a DEX with out-of-order value strings -> V2 must fail

`g5.dex_unpack.refuses.a.bad.container` -- the tool refuses a
    container that is not PDX1, refuses one whose key is wrong, and
    refuses an APK that carries no container, rather than returning
    garbage.
"""
import hashlib
import json
import os
import shutil
import struct
import sys
import tempfile
import zipfile

from _common import BASE, TOOLS, tool

TOOL = tool("g5_dex_unpack.py")
APK = os.path.join(BASE, "work", "samples", "round4", "xopprotector",
                   "newpipe-xop.apk")
SHELL_PACKAGE = "com/yqsh/protector/shell/"

if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

_CACHE = {}


def _load(path):
    """Import the unpacker at `path`."""
    key = os.path.abspath(path)
    if key in _CACHE:
        return _CACHE[key]
    import importlib.util
    parent = os.path.dirname(os.path.abspath(path))
    if parent not in sys.path:
        sys.path.insert(0, parent)
    spec = importlib.util.spec_from_file_location("g5_dex_unpack_under_test",
                                                  key)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    _CACHE[key] = mod
    return mod


def _mod():
    """The unpacker under test."""
    path = os.environ.get("HEX_DEX_UNPACK_UNDER_TEST") or TOOL
    if not os.path.isfile(path):
        return None, path
    return _load(path), path


def _synth(tmp, entries):
    """A synthetic recovery report over `entries` [(name, bytes)].

    This is how the referee is fed the WRONG input: the report is
    built exactly the way unpack_apk() builds it, so the referee sees
    a real report and the check under test is the only thing that
    differs.
    """
    report = {"dexes": []}
    for name, data in entries:
        path = os.path.join(tmp, name)
        with open(path, "wb") as fh:
            fh.write(data)
        report["dexes"].append({
            "name": name,
            "path": path,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        })
    return report


def _checks_named(checks, prefix):
    return [c for c in checks if c[0].startswith(prefix)]


# ---------------------------------------------------------------- item 1

def produces_the_real_dex():
    """The unpack on the REAL sample, verified."""
    lines = []
    if not os.path.isfile(APK):
        return False, "the packed sample is missing: %s" % APK
    mod, path = _mod()
    if mod is None:
        return False, "%s is missing" % path

    out_dir = tempfile.mkdtemp(prefix="g5dex-out-")
    try:
        report = mod.unpack_apk(APK, out_dir)
        if not report.get("ok"):
            return False, "the unpack did not report ok: %r" % (report,)
        if not report["dexes"]:
            return False, "the unpack recovered no DEX"
        lines.append("the key chain was walked and %d DEX(es) recovered"
                     % len(report["dexes"]))

        ok, checks = mod.verify_unpacked(APK, report)
        failed = [c for c in checks if not c[1]]
        if failed:
            return False, ("the V1..V5 referee failed: %s"
                           % "; ".join("%s (%s)" % (c[0], c[2])
                                       for c in failed))
        lines.append("all %d V1..V5 checks pass" % len(checks))

        # ---- the recovered DEXes carry the app's OWN classes
        with zipfile.ZipFile(APK) as zf:
            cfg = json.loads(zf.read("assets/protector/config.json"))
        prefix = "L" + cfg["package"].replace(".", "/") + "/"
        own = 0
        shell = 0
        for d in report["dexes"]:
            types = mod.dex_class_strings(d["path"])
            own += len([t for t in types if t.startswith(prefix)])
            shell += len([t for t in types
                          if t.startswith("L" + SHELL_PACKAGE)])
        if own < 100:
            return False, ("the recovered DEXes carry only %d classes under "
                           "%s -- that is not the app's code"
                           % (own, cfg["package"]))
        if shell:
            return False, ("the recovered DEXes carry %d shell classes; the "
                           "unpack returned the stub" % shell)
        lines.append("the recovered DEXes carry %d classes under %s and no "
                     "shell class" % (own, cfg["package"]))

        # ---- and they are NOT what the protected APK already shipped
        with zipfile.ZipFile(APK) as zf:
            root_hashes = set()
            shell_sizes = []
            for info in zf.infolist():
                if not info.filename.endswith(".dex"):
                    continue
                data = zf.read(info)
                root_hashes.add(hashlib.sha256(data).hexdigest())
                if SHELL_PACKAGE.encode() in data:
                    shell_sizes.append((info.filename, len(data)))
        for d in report["dexes"]:
            if d["sha256"] in root_hashes:
                return False, ("the recovered %s is byte-identical to a DEX "
                               "the protected APK already shipped -- "
                               "nothing was recovered" % d["name"])
        lines.append("no recovered DEX is a copy of a root DEX of the "
                     "protected APK")

        # ---- the shell stub IS in the APK, so the unpack was needed
        if not shell_sizes:
            return False, ("the packed APK carries no shell stub, so the "
                           "sample does not exercise the gap")
        lines.append("the protected APK's shell stub is %s"
                     % ", ".join("%s (%d bytes)" % s for s in shell_sizes))
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)

    return True, "\n".join(lines)


# ---------------------------------------------------------------- item 2

def key_chain():
    """Each link of the key chain, measured on its own."""
    lines = []
    mod, path = _mod()
    if mod is None:
        return False, "%s is missing" % path
    if not os.path.isfile(APK):
        return False, "the packed sample is missing: %s" % APK

    tmp = tempfile.mkdtemp(prefix="g5dex-chain-")
    try:
        with zipfile.ZipFile(APK) as zf:
            so = None
            for info in zf.infolist():
                if info.filename.endswith("libprotector.so"):
                    so = os.path.join(tmp, "libprotector.so")
                    with open(so, "wb") as fh:
                        fh.write(zf.read(info))
                    break
            if so is None:
                return False, "the packed APK carries no libprotector.so"
            cfg = json.loads(zf.read("assets/protector/config.json"))
            blob = zf.read("assets/protector/dexes.zip")

        # ---- link 1: the wrap key out of .protwrap
        k_wrap = mod.recover_wrap_key(so)
        if len(k_wrap) != 16:
            return False, "the wrap key is %d bytes, not 16" % len(k_wrap)
        lines.append("K_wrap recovered from .protwrap (%s)"
                     % k_wrap.hex()[:16])

        # ---- link 2: the master key out of the RC4'd .bitcode
        master = mod.recover_master(so)
        if len(master) != 32:
            return False, "the master key is %d bytes, not 32" % len(master)
        lines.append("K_master recovered from the decrypted .bitcode (%s)"
                     % master.hex()[:16])

        # ---- link 3: the HKDF-derived DEX key
        key = mod.derive_dex_key(master, cfg["app_sign_sha256"],
                                 cfg["package"])
        if len(key) != 16:
            return False, "the DEX key is %d bytes, not 16" % len(key)
        lines.append("K_dex derived by HKDF over the master, the cert hash "
                     "and the package (%s)" % key.hex()[:16])

        # ---- the WRONG cert must give a different key
        other = mod.derive_dex_key(master, "00" * 32, cfg["package"])
        if other == key:
            return False, ("a wrong cert hash derived the SAME key -- the "
                           "cert is not part of the derivation")
        lines.append("a wrong cert hash derives a different key (the cert "
                     "is really in the derivation)")

        # ---- link 4: the PDX1 decryption
        plain = mod.decrypt_pdx1(blob, key)
        if plain[:4] != b"PK\x03\x04":
            return False, ("the container decrypted to %r, which is not a "
                           "ZIP" % plain[:4])
        lines.append("the PDX1 container decrypted to a %d-byte ZIP"
                     % len(plain))

        # ---- a wrong key must NOT decrypt
        try:
            mod.decrypt_pdx1(blob, other)
        except mod.UnpackError:
            lines.append("the wrong key does not decrypt the container")
        else:
            return False, ("the wrong key decrypted the container -- the "
                           "chain is not the chain")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return True, "\n".join(lines)


# ---------------------------------------------------------------- item 3

def has_teeth():
    """The V1..V5 referee has teeth: the wrong input must fail it."""
    lines = []
    mod, path = _mod()
    if mod is None:
        return False, "%s is missing" % path
    if not os.path.isfile(APK):
        return False, "the packed sample is missing: %s" % APK

    tmp = tempfile.mkdtemp(prefix="g5dex-teeth-")
    try:
        with zipfile.ZipFile(APK) as zf:
            shell_dex = zf.read("classes.dex")
            root_business = zf.read("classes3.dex")

        # ---- the baseline: the real recovery passes
        out_dir = os.path.join(tmp, "real")
        report = mod.unpack_apk(APK, out_dir)
        ok, checks = mod.verify_unpacked(APK, report)
        if not ok:
            return False, ("the referee already fails on the real recovery: "
                           "%s" % "; ".join(c[0] for c in checks if not c[1]))
        lines.append("the real recovery passes all %d checks" % len(checks))

        # ---- TEETH 1: a corrupted DEX must fail V1
        raw = open(report["dexes"][0]["path"], "rb").read()
        broken = raw[:0x100] + b"\xff" * 300 + raw[0x400:]
        rep = _synth(tmp, [("classes.dex", broken)])
        ok, checks = mod.verify_unpacked(APK, rep)
        v1 = _checks_named(checks, "V1 ")
        if not v1:
            return False, "the referee has no V1 check"
        if any(c[1] for c in v1):
            return False, ("a corrupted DEX still passes V1 -- the "
                           "validity check has no teeth")
        lines.append("a corrupted DEX fails V1 (%s)" % v1[0][2])

        # ---- TEETH 2: the shell stub must fail V3 / V3b / V3c / V5
        rep = _synth(tmp, [("classes.dex", shell_dex)])
        ok, checks = mod.verify_unpacked(APK, rep)
        for prefix, what in (("V3 ", "V3 (not the shell stub)"),
                             ("V3b ", "V3b (no shell class)"),
                             ("V3c ", "V3c (the app's classes)"),
                             ("V5 ", "V5 (not the shell DEX)")):
            got = _checks_named(checks, prefix)
            if not got:
                return False, "the referee has no %s check" % prefix.strip()
            if any(c[1] for c in got):
                return False, ("the shell stub still passes %s -- that check "
                               "has no teeth" % what)
        lines.append("the shell stub fails V3, V3b, V3c and V5")

        # ---- TEETH 3: a root DEX of the protected APK must fail V4
        rep = _synth(tmp, [("classes.dex", root_business)])
        ok, checks = mod.verify_unpacked(APK, rep)
        v4 = _checks_named(checks, "V4 ")
        if not v4:
            return False, "the referee has no V4 check"
        if any(c[1] for c in v4):
            return False, ("a DEX the protected APK already shipped still "
                           "passes V4 -- the copy check has no teeth")
        lines.append("a root DEX of the protected APK fails V4")

        # ---- TEETH 4: out-of-order value strings must fail V2
        # ART's DexFileVerifier rejects a DEX whose adjacent VALUE
        # strings are out of order; a strict verify calls it invalid
        # without naming the deviation, so V2 asks LENIENTLY.  The
        # DEX below is the recovered classes2.dex with two adjacent
        # value strings' string_ids entries swapped: structurally
        # intact, but ART would refuse it.
        data = bytearray(open(report["dexes"][-1]["path"], "rb").read())
        n = struct.unpack_from("<I", data, 0x38)[0]
        off = struct.unpack_from("<I", data, 0x3C)[0]
        type_n = struct.unpack_from("<I", data, 0x40)[0]
        type_off = struct.unpack_from("<I", data, 0x44)[0]
        type_str = set(struct.unpack_from("<I", data, type_off + 4 * i)[0]
                       for i in range(type_n))

        def _str_at(o):
            p = o
            while True:
                b = data[p]
                p += 1
                if not (b & 0x80):
                    break
            end = data.find(b"\x00", p)
            return bytes(data[p:end])

        swap = None
        for i in range(n - 1):
            if i in type_str or (i + 1) in type_str:
                continue
            a = _str_at(struct.unpack_from("<I", data, off + 4 * i)[0])
            b = _str_at(struct.unpack_from("<I", data, off + 4 * (i + 1))[0])
            if b < a:
                swap = i
                break
        if swap is None:
            return False, ("no adjacent value-string pair to swap -- the "
                           "sample no longer exercises V2")
        i = swap
        o0 = struct.unpack_from("<I", data, off + 4 * i)[0]
        o1 = struct.unpack_from("<I", data, off + 4 * (i + 1))[0]
        struct.pack_into("<I", data, off + 4 * i, o1)
        struct.pack_into("<I", data, off + 4 * (i + 1), o0)

        rep = _synth(tmp, [("classes2.dex", bytes(data))])
        ok, checks = mod.verify_unpacked(APK, rep)
        v2 = _checks_named(checks, "V2 ")
        if not v2:
            return False, "the referee has no V2 check"
        if any(c[1] for c in v2):
            return False, ("a DEX with out-of-order value strings still "
                           "passes V2 -- the ART-deviation check has no "
                           "teeth")
        lines.append("a DEX with out-of-order value strings fails V2 (%s)"
                     % v2[0][2])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return True, "\n".join(lines)


# ---------------------------------------------------------------- item 4

def refuses_a_bad_container():
    """A container that is not PDX1, or a wrong key, is refused."""
    lines = []
    mod, path = _mod()
    if mod is None:
        return False, "%s is missing" % path

    # ---- a blob that is not PDX1
    try:
        mod.decrypt_pdx1(b"PK\x03\x04not a container", b"\x00" * 16)
    except mod.UnpackError:
        lines.append("a blob that is not PDX1 is refused")
    else:
        return False, "a blob that is not PDX1 was NOT refused"

    # ---- a PDX1 blob with the wrong key
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = bytes(range(16))
    blob = b"PDX1" + AESGCM(key).encrypt(b"n" * 12, b"payload", None)
    try:
        mod.decrypt_pdx1(blob, bytes(16))
    except mod.UnpackError:
        lines.append("a PDX1 blob with the wrong key is refused")
    else:
        return False, "a PDX1 blob with the WRONG KEY was not refused"

    # ---- a truncated blob
    try:
        mod.decrypt_pdx1(b"PDX1" + b"\x00" * 4, key)
    except mod.UnpackError:
        lines.append("a truncated container is refused")
    else:
        return False, "a truncated container was NOT refused"

    # ---- and an APK with no container at all
    tmp = tempfile.mkdtemp(prefix="g5dex-bad-")
    try:
        empty = os.path.join(tmp, "empty.apk")
        with zipfile.ZipFile(empty, "w") as zf:
            zf.writestr("AndroidManifest.xml", "not really an apk")
        try:
            mod.unpack_apk(empty, os.path.join(tmp, "out"))
        except mod.UnpackError:
            lines.append("an APK with no container is refused")
        else:
            return False, "an APK with NO CONTAINER was not refused"

        # ---- and an APK whose container is not PDX1
        notpdx = os.path.join(tmp, "notpdx.apk")
        with zipfile.ZipFile(notpdx, "w") as zf:
            zf.writestr("assets/protector/dexes.zip", b"NOTPDX1payload")
            zf.writestr("assets/protector/config.json", "{}")
        try:
            mod.unpack_apk(notpdx, os.path.join(tmp, "out2"))
        except mod.UnpackError:
            lines.append("an APK whose container is not PDX1 is refused")
        else:
            return False, "an APK with a NON-PDX1 container was not refused"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return True, "\n".join(lines)


def register(item):
    item("g5.dex_unpack.produces.the.real.dex",
         "G5 DEX unpacking",
         "the protected APK's shell stub is unpacked into the REAL DEXes: "
         "the app's own classes, no shell class, valid with no ART "
         "deviation, and not copies of the DEXes the APK already shipped",
         produces_the_real_dex)
    item("g5.dex_unpack.key.chain",
         "G5 DEX unpacking",
         "each link of the key chain is measured on its own: the wrap key "
         "out of .protwrap, the master key out of the RC4'd .bitcode, the "
         "HKDF-derived DEX key (a wrong cert gives a different key), and "
         "the PDX1 decryption",
         key_chain)
    item("g5.dex_unpack.has.teeth",
         "G5 DEX unpacking",
         "the V1..V5 referee has teeth: a corrupted DEX fails V1, the "
         "shell stub fails V3/V3b/V3c/V5, a root DEX fails V4, and a DEX "
         "with out-of-order value strings fails V2",
         has_teeth)
    item("g5.dex_unpack.refuses.a.bad.container",
         "G5 DEX unpacking",
         "the unpack refuses a container that is not PDX1, one whose key "
         "is wrong, a truncated one, and an APK that carries no container "
         "at all",
         refuses_a_bad_container)
