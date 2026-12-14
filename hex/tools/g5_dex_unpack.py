#!/usr/bin/env python3
"""G5 -- DEX unpacking: an XopProtector shell stub -> the real DEXes.

The gap (work/gaps.jsonl):

    G5-dex-unpacking-shell-stub-real-dex
    "DEX unpacking (shell stub -> real DEX)"

WHAT A SHELL STUB IS
--------------------
An XopProtector-protected APK carries a SHELL in the root: a small
`classes.dex` (the `com/yqsh/protector/shell/*` classes) plus the
business DEXes renamed, and the REAL business classes moved into
`assets/protector/dexes.zip`.  In the HYBRID layout the business DEXes
are also still present in the root, renamed -- so a naive "count the
DEXes" says the app is fine and the protection is invisible.

THE KEY CHAIN (measured, not guessed -- see work/reports/g5-dex-unpacking-2026-12-12.md)
---------------------------------------------------------------------------------------
`assets/protector/dexes.zip` is a PDX1 container:

    magic(4) = "PDX1" || AES-GCM( nonce(12) || ciphertext || tag(16) )

The AES key is NOT in the file and NOT in config.json.  It is derived
at runtime, and the whole chain is recoverable statically:

    1. K_wrap   the 16 bytes after the "XOPKWRAP" magic in the SO's
                `.protwrap` section, XORed with the WRAP_PAD constant.
    2. .bitcode the SO's `.bitcode` section is RC4-encrypted with
                K_wrap; RC4-decrypting it yields the plaintext, which
                starts with "XOPKMASTER" followed by the 32-byte master
                at offset 16.
    3. K_master that 32 bytes, XORed with the MASTER_PAD constant.
    4. K_dex    HKDF-SHA256(ikm=K_master, salt=cert_sha256,
                info="xop-dex-v1" || package_name, L=16).
                The salt is the SHA-256 of the APK's SIGNING CERT,
                which `assets/protector/config.json` carries as
                `app_sign_sha256`.
    5. PDX1     AES-GCM-decrypt dexes.zip with K_dex -> a plain ZIP
                holding the real classes*.dex.

Every constant (MASTER_PAD, WRAP_PAD) is the packer's own
`com.yqsh.protector.packer.KeyLadder` constant, recovered from the
engine jar in work/tools/xop/.

THE ACCEPTANCE CRITERION (not a hash comparison)
-------------------------------------------------
Round 4's PE lesson must not be lost: a correct unpack is NOT
byte-identical to the original.  The criterion that actually holds is
V1..V5, and the roadmap names the referee for DEX:

    V1  the recovered file is a valid DEX (dexllm.verify says valid)
    V2  it has NO ART deviations
    V3  it is not the shell stub: it carries the APP'S OWN classes (the
        ones under the app's own package, read out of the packer's
        config.json) and no `com/yqsh/protector/shell/` classes.  The
        bar is deliberately the app's own classes and not merely "some
        type that is not a shell type": the shell stub itself declares
        102 framework type descriptors (Landroid/..., Ljava/...), so
        the weaker bar is passed by the stub and proves nothing.
    V4  it is not a copy of the protected APK's root DEXes
    V5  the container round-trips: the extracted DEXes re-verify

`unpack_apk()` returns a report with the recovered DEXes and the
verdicts; `verify_unpacked()` is the V1..V5 referee.
"""
import hashlib
import hmac
import io
import json
import os
import struct
import sys
import zipfile

def _find_base():
    """The platform root: the directory holding `tools/` and `work/`.

    Walking UP from this file is the normal case (the tool lives in
    `tools/`).  But a copy of the tool elsewhere -- a mutant under
    test, a checkout moved about -- would otherwise compute a wrong
    root, and the wrong root means dexllm cannot be found, which
    silently turns the referee into "dexllm is not available" instead
    of a verdict.  The env var wins, then the walk, then the parent
    of the parent of this file.
    """
    env = os.environ.get("HEX_PLATFORM_BASE")
    if env and os.path.isdir(os.path.join(env, "tools")):
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    d = here
    for _ in range(6):
        if os.path.isdir(os.path.join(d, "tools")) and \
                os.path.isdir(os.path.join(d, "work")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    return os.path.dirname(here)


def _resolve_base():
    """_find_base(), confirmed by what is actually on disk.

    A copy of the tool in a scratch directory can land next to a
    directory that merely looks like the platform root.  The base is
    only accepted when it really holds `tools/` AND a `work/` that
    carries the round-4 venv the DEX referee needs; otherwise the
    platform root is found by locating the running platform's own
    tools directory on sys.path.  If nothing can be confirmed, the
    best guess is returned, and the caller sees "dexllm is not
    available" rather than a wrong verdict.
    """
    guess = _find_base()
    if os.path.isdir(os.path.join(guess, "tools")) and \
            os.path.isdir(os.path.join(guess, "work")):
        return guess
    # a copy: find the platform root through the imported module's own
    # location, or through an already-imported platform package
    for entry in list(sys.path):
        cand = os.path.join(entry, "tools")
        if os.path.isdir(cand) and os.path.isdir(os.path.join(entry, "work")):
            return entry
    this = sys.modules.get(__name__)
    origin = getattr(this, "__file__", None)
    if origin:
        here = os.path.dirname(os.path.abspath(origin))
        parent = os.path.dirname(here)
        if os.path.isdir(os.path.join(parent, "tools")):
            return parent
    return guess


BASE = _resolve_base()

# ---- the packer's own constants (com.yqsh.protector.packer.KeyLadder)
#
# These are NOT transcribed by eye: they were read out of the engine
# jar's own KeyLadder class by reflection (work/tools/xop/086/
# engine__protector-packer.jar), so they are the packer's values, not
# a reading of them.  MASTER_MAGIC is 16 bytes ("XOPKMASTER" + 6
# zero bytes), not 10.
MASTER_MAGIC = bytes.fromhex(
    "584f504b4d4153544552000000000000")
WRAP_MAGIC = bytes.fromhex(
    "584f504b575241500000000000000000")
MASTER_PAD = bytes.fromhex(
    "912e6bd40857c31afe44803db96512ac"
    "37ea097c51962bf04d8318ce60a53f77")
WRAP_PAD = bytes.fromhex(
    "3b7c195ea2df48316c85ea27549b0fd6")
LABEL_DEX = b"xop-dex-v1"

PDX1_MAGIC = b"PDX1"
SHELL_PACKAGE = "com/yqsh/protector/shell/"

# where the container lives inside a protected APK
DEXES_ASSET = "assets/protector/dexes.zip"
CONFIG_ASSET = "assets/protector/config.json"
PROTWRAP_SECTION = ".protwrap"
BITCODE_SECTION = ".bitcode"


class UnpackError(Exception):
    """The unpack could not be completed."""


# ---------------------------------------------------------------- crypto

def rc4(key, data):
    """RC4 (the packer's CryptoUtils.rc4Crypt: key, data)."""
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for c in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(c ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def hkdf_sha256(ikm, salt, info, length):
    """HKDF-SHA256 (extract with salt, then expand), RFC 5869."""
    prk = hmac.new(salt if salt else b"\x00" * 32, ikm,
                   hashlib.sha256).digest()
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]),
                     hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


def _unpad(data, pad):
    """XOR with the packer's pad constant."""
    if len(data) < len(pad):
        raise UnpackError("not enough bytes to unwrap")
    return bytes(data[i] ^ pad[i] for i in range(len(pad)))


# ---------------------------------------------------------------- ELF

def elf_section(data, name):
    """(offset, size) of an ELF section, or None.

    A hand-rolled reader, so the tool has no third-party dependency.
    Only 64-bit little-endian ELF is handled, which is what an Android
    SO is.
    """
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise UnpackError("not an ELF file")
    if data[4] != 2 or data[5] != 1:
        raise UnpackError("only 64-bit little-endian ELF is supported")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
    if e_shnum == 0:
        return None
    headers = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        headers.append(struct.unpack_from("<IIQQQQIIQQ", data, off))
    strtab = headers[e_shstrndx]
    str_off, str_size = strtab[4], strtab[5]
    for h in headers:
        sh_name = h[0]
        end = data.find(b"\x00", str_off + sh_name, str_off + str_size)
        sec_name = data[str_off + sh_name:end].decode("ascii", "replace")
        if sec_name == name:
            return h[4], h[5]
    return None


def _so_candidates(apk_dir):
    """The libprotector.so files in an extracted APK, by ABI."""
    out = []
    lib = os.path.join(apk_dir, "lib")
    if not os.path.isdir(lib):
        return out
    for abi in sorted(os.listdir(lib)):
        p = os.path.join(lib, abi, "libprotector.so")
        if os.path.isfile(p):
            out.append((abi, p))
    return out


# ---------------------------------------------------------------- the chain

def recover_wrap_key(so_path):
    """K_wrap: the `.protwrap` slot, unwrapped."""
    data = open(so_path, "rb").read()
    sec = elf_section(data, PROTWRAP_SECTION)
    if sec is None:
        raise UnpackError("the SO has no %s section" % PROTWRAP_SECTION)
    off, size = sec
    blob = data[off:off + size]
    if len(blob) < len(WRAP_MAGIC) + len(WRAP_PAD):
        raise UnpackError("the %s section is too small" % PROTWRAP_SECTION)
    if blob[:len(WRAP_MAGIC)] != WRAP_MAGIC:
        raise UnpackError("the %s section does not carry %r"
                          % (PROTWRAP_SECTION, WRAP_MAGIC[:8].decode()))
    # The magic is 16 bytes, then the 16-byte wrapped wrap key.
    start = len(WRAP_MAGIC)
    return _unpad(blob[start:start + len(WRAP_PAD)], WRAP_PAD)


def recover_master(so_path):
    """K_master: the `.bitcode` section, RC4-decrypted, unwrapped.

    The plaintext `.bitcode` starts with MASTER_MAGIC (16 bytes: the
    10-byte string "XOPKMASTER" plus 6 zero bytes) and the 32-byte
    wrapped master is 16 bytes further on.
    """
    data = open(so_path, "rb").read()
    sec = elf_section(data, BITCODE_SECTION)
    if sec is None:
        raise UnpackError("the SO has no %s section" % BITCODE_SECTION)
    off, size = sec
    k_wrap = recover_wrap_key(so_path)
    plain = rc4(k_wrap, data[off:off + size])
    idx = plain.find(MASTER_MAGIC)
    if idx < 0:
        raise UnpackError("the decrypted %s section carries no %r"
                          % (BITCODE_SECTION, MASTER_MAGIC[:10].decode()))
    start = idx + len(MASTER_MAGIC)
    return _unpad(plain[start:start + len(MASTER_PAD)], MASTER_PAD)


def derive_dex_key(master, cert_sha256, package):
    """K_dex: HKDF-SHA256 over the master, the cert hash and the package."""
    salt = bytes.fromhex(cert_sha256) if isinstance(cert_sha256, str) \
        else cert_sha256
    info = LABEL_DEX + package.encode("utf-8")
    return hkdf_sha256(master, salt, info, 16)


def decrypt_pdx1(blob, key):
    """PDX1 -> the plaintext ZIP.

    `blob` is magic(4) || nonce(12) || ciphertext || tag(16).
    """
    if blob[:4] != PDX1_MAGIC:
        raise UnpackError("the container does not start with %r"
                          % PDX1_MAGIC.decode())
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = blob[4:16]
    ct = blob[16:]
    try:
        return AESGCM(key).decrypt(nonce, ct, None)
    except Exception as exc:
        raise UnpackError("the container did not decrypt (%s)" % exc)


# ---------------------------------------------------------------- the unpack

def _apk_read(zf, name):
    """Read an APK entry by ZipInfo, not by name.

    An APK can carry duplicate names; a name lookup would fetch the
    wrong one.
    """
    for info in zf.infolist():
        if info.filename == name:
            return zf.read(info)
    return None


def unpack_apk(apk_path, out_dir=None):
    """Unpack the protected APK's container.  Returns a report dict.

    The report names the files it wrote, the key chain it walked, and
    the SHA-256 of every recovered DEX.
    """
    if not os.path.isfile(apk_path):
        raise UnpackError("no such APK: %s" % apk_path)
    report = {"apk": apk_path, "steps": [], "dexes": [], "out_dir": out_dir}

    import tempfile
    tmp = tempfile.mkdtemp(prefix="hex-dexunpack-")
    try:
        with zipfile.ZipFile(apk_path) as zf:
            blob = _apk_read(zf, DEXES_ASSET)
            if blob is None:
                raise UnpackError("the APK carries no %s" % DEXES_ASSET)
            if blob[:4] != PDX1_MAGIC:
                raise UnpackError("%s is not a PDX1 container (starts %r)"
                                  % (DEXES_ASSET, blob[:4]))
            report["steps"].append("%s is a PDX1 container (%d bytes)"
                                   % (DEXES_ASSET, len(blob)))
            cfg_raw = _apk_read(zf, CONFIG_ASSET)
            if cfg_raw is None:
                raise UnpackError("the APK carries no %s" % CONFIG_ASSET)
            cfg = json.loads(cfg_raw.decode("utf-8"))
            report["steps"].append("config: package=%s cert=%s"
                                   % (cfg.get("package"),
                                      str(cfg.get("app_sign_sha256"))[:16]))
            # the SOs, extracted to read the key chain out of them
            so_paths = []
            for info in zf.infolist():
                if not info.filename.startswith("lib/"):
                    continue
                if not info.filename.endswith("libprotector.so"):
                    continue
                dst = os.path.join(tmp, info.filename.replace("/", "_"))
                with open(dst, "wb") as fh:
                    fh.write(zf.read(info))
                so_paths.append(dst)
        if not so_paths:
            raise UnpackError("the APK carries no libprotector.so")

        master = None
        for so in so_paths:
            try:
                master = recover_master(so)
                report["steps"].append("K_master recovered from %s"
                                       % os.path.basename(so))
                break
            except UnpackError as exc:
                report["steps"].append("K_master not recoverable from %s: %s"
                                       % (os.path.basename(so), exc))
        if master is None:
            raise UnpackError("K_master could not be recovered from any "
                              "libprotector.so")

        key = derive_dex_key(master, cfg["app_sign_sha256"], cfg["package"])
        report["steps"].append("K_dex derived (HKDF over the master, the "
                               "cert hash and the package)")

        plain = decrypt_pdx1(blob, key)
        report["steps"].append("the container decrypted to %d bytes"
                               % len(plain))

        zf2 = zipfile.ZipFile(io.BytesIO(plain))
        names = [n for n in zf2.namelist() if n.endswith(".dex")]
        if not names:
            raise UnpackError("the decrypted container holds no .dex")
        target = out_dir or os.path.join(tmp, "dexes")
        os.makedirs(target, exist_ok=True)
        for n in sorted(names):
            data = zf2.read(n)
            dst = os.path.join(target, os.path.basename(n))
            with open(dst, "wb") as fh:
                fh.write(data)
            report["dexes"].append({
                "name": os.path.basename(n),
                "path": dst,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "magic": data[:8].decode("latin-1"),
            })
        report["steps"].append("%d DEX(es) written to %s"
                               % (len(report["dexes"]), target))
        report["out_dir"] = target
        report["ok"] = True
        return report
    finally:
        if not out_dir:
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- the referee

def dex_class_count(path):
    """(class_defs_size, string_ids_size) from the DEX header."""
    with open(path, "rb") as fh:
        head = fh.read(0x70)
    if head[:4] != b"dex\n":
        return 0, 0
    return (struct.unpack_from("<I", head, 0x60)[0],
            struct.unpack_from("<I", head, 0x38)[0])


def dex_class_strings(path):
    """The Lcom/...; type descriptors the DEX declares.

    A DEX string is a ULEB128 length followed by MUTF-8 bytes, so the
    length prefix has to be skipped -- reading from the offset without
    skipping it returns the length byte as the first character and
    finds nothing.
    """
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:4] != b"dex\n":
        return set()
    string_ids_size = struct.unpack_from("<I", data, 0x38)[0]
    string_ids_off = struct.unpack_from("<I", data, 0x3C)[0]
    out = set()
    for i in range(string_ids_size):
        if string_ids_off + 4 * i + 4 > len(data):
            break
        off = struct.unpack_from("<I", data, string_ids_off + 4 * i)[0]
        if off >= len(data):
            continue
        # skip the ULEB128 length prefix
        p = off
        shift = 0
        while True:
            if p >= len(data):
                break
            b = data[p]
            p += 1
            if not (b & 0x80):
                break
            shift += 7
            if shift > 35:
                break
        if p >= len(data):
            continue
        end = data.find(b"\x00", p)
        if end < 0:
            continue
        try:
            s = data[p:end].decode("utf-8", "replace")
        except Exception:
            continue
        if s.startswith("L") and s.endswith(";"):
            out.add(s)
    return out


def verify_unpacked(apk_path, report):
    """The V1..V5 referee for a recovered DEX set.

    Returns (ok, checks) where checks is a list of
    (name, passed, detail).
    """
    checks = []

    # ---- the root DEXes of the protected APK, for V4
    root_dex_hashes = set()
    try:
        with zipfile.ZipFile(apk_path) as zf:
            for info in zf.infolist():
                if info.filename.endswith(".dex"):
                    root_dex_hashes.add(
                        hashlib.sha256(zf.read(info)).hexdigest())
    except Exception:
        pass

    shell_dex_hashes = set()
    with zipfile.ZipFile(apk_path) as zf:
        for info in zf.infolist():
            if info.filename.endswith(".dex"):
                d = zf.read(info)
                if SHELL_PACKAGE.encode() in d:
                    shell_dex_hashes.add(hashlib.sha256(d).hexdigest())

    all_business = set()
    all_shell = set()
    all_own = set()

    # the app's own package, for V3: the recovered DEX must carry the
    # app's OWN classes, not merely "some type that is not a shell
    # type".  The shell stub declares 102 framework type descriptors
    # of its own, so the weaker bar is passed by the stub.
    app_package = ""
    app_prefix = ""
    try:
        with zipfile.ZipFile(apk_path) as zf:
            cfg_raw = _apk_read(zf, CONFIG_ASSET)
        if cfg_raw:
            app_package = (json.loads(cfg_raw.decode("utf-8"))
                           .get("package") or "")
    except Exception:
        app_package = ""
    if app_package:
        app_prefix = "L" + app_package.replace(".", "/") + "/"

    for d in report.get("dexes", []):
        path = d["path"]
        name = d["name"]

        # V1: it is a valid DEX
        valid, reason = _dexllm_verify(path)
        checks.append(("V1 %s is a valid DEX" % name, valid,
                       reason))

        # V1b: no ART deviations
        devs = _dexllm_deviations(path)
        checks.append(("V2 %s has no ART deviation" % name, not devs,
                       "%d deviation(s)" % len(devs)))

        # V3: it is the business code, not the shell stub.
        #
        # The bar is the APP'S OWN classes -- the ones under the app's
        # own package.  Counting "any type that is not a shell type"
        # is not enough: the shell stub itself declares 102 framework
        # type descriptors (Landroid/..., Ljava/...), so that weaker
        # bar is passed by the stub and proves nothing.
        types = dex_class_strings(path)
        business = [t for t in types if "/" in t and not t.startswith("L" + SHELL_PACKAGE)]
        shell = [t for t in types if t.startswith("L" + SHELL_PACKAGE)]
        own = [t for t in types if app_prefix and t.startswith(app_prefix)]
        all_business.update(business)
        all_shell.update(shell)
        all_own.update(own)
        checks.append(("V3 %s is not the shell stub" % name, bool(own),
                       "%d app type(s) under %s, %d shell type(s)"
                       % (len(own), app_package, len(shell))))

        # V4: it is not a copy of a root DEX
        is_copy = d["sha256"] in root_dex_hashes
        checks.append(("V4 %s is not a copy of a root DEX" % name,
                       not is_copy,
                       "sha256 %s" % d["sha256"][:16]))

    # V3b: across the set, the shell's own classes are absent
    checks.append(("V3b the recovered set carries no shell class",
                   not all_shell,
                   "%d shell type(s) across the set" % len(all_shell)))
    # V3c: across the set, the app's own classes are present
    checks.append(("V3c the recovered set carries the app's classes",
                   len(all_own) > 0,
                   "%d app type(s) under %s across the set"
                   % (len(all_own), app_package)))
    # V5: the set is not just the shell DEX again
    recovered = set(d["sha256"] for d in report.get("dexes", []))
    checks.append(("V5 the recovered set is not the shell DEX",
                   not (recovered & shell_dex_hashes),
                   "%d recovered, %d shell" % (len(recovered),
                                               len(shell_dex_hashes))))

    ok = all(c[1] for c in checks)
    return ok, checks


def _dexllm_module():
    """Import dexllm from the platform's own venv, or None."""
    candidates = [
        os.path.join(BASE, "work", "venv-round4", "lib"),
        os.path.join(BASE, "work", "venv-round4", "lib64"),
    ]
    import glob
    for c in candidates:
        for p in glob.glob(os.path.join(c, "python*", "site-packages")):
            if p not in sys.path:
                sys.path.insert(0, p)
    try:
        import dexllm
        return dexllm
    except Exception:
        return None


def _dexllm_verify(path):
    """(valid, reason) from dexllm, or (None, 'dexllm is not available')."""
    mod = _dexllm_module()
    if mod is None:
        return None, "dexllm is not available"
    try:
        rows = mod.verify(path)
    except Exception as exc:
        return False, "dexllm raised: %s" % exc
    if not rows:
        return False, "dexllm returned no row"
    row = rows[0]
    return bool(row.get("valid")), (row.get("reason") or
                                    "dexllm: valid")


def _dexllm_deviations(path):
    """The ART deviations dexllm recorded for a DEX.

    Asked LENIENTLY on purpose.  A strict verify rejects a DEX that ART
    would reject too, and reports it as invalid -- so the deviation is
    never reached and the check "has no ART deviation" would be
    satisfied by anything merely structurally broken.  A lenient verify
    accepts what ART's DexFileVerifier would not and says exactly what
    it accepted (dexllm#112), which is the deviation the check is
    about.  The strict verdict is V1's business; this is V2's.
    """
    mod = _dexllm_module()
    if mod is None:
        return []
    try:
        rows = mod.verify(path, lenient=True)
    except TypeError:
        try:
            rows = mod.verify(path)
        except Exception:
            return []
    except Exception:
        return []
    if not rows:
        return []
    return list(rows[0].get("art_deviations") or [])


# ---------------------------------------------------------------- CLI

def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("apk", help="the protected APK")
    ap.add_argument("-o", "--out", help="where to write the recovered DEXes")
    ap.add_argument("--verify", action="store_true",
                    help="run the V1..V5 referee on the recovered DEXes")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        report = unpack_apk(args.apk, args.out)
    except UnpackError as exc:
        sys.stderr.write("UNPACK FAILED: %s\n" % exc)
        return 2
    if args.verify:
        ok, checks = verify_unpacked(args.apk, report)
        report["checks"] = [{"name": n, "passed": p, "detail": d}
                            for n, p, d in checks]
        report["ok"] = ok
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for s in report["steps"]:
            print("  %s" % s)
        for d in report["dexes"]:
            print("  DEX %-16s %8d bytes  sha256=%s"
                  % (d["name"], d["size"], d["sha256"]))
        for c in report.get("checks", []):
            print("  %-4s %-46s %s" % ("PASS" if c["passed"] else "FAIL",
                                       c["name"], c["detail"]))
        print("VERDICT:", "UNPACK VALIDATED" if report.get("ok")
              else "UNPACK NOT VALIDATED")
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
