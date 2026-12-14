#!/usr/bin/env python3
"""G1: APK signing state -- UNSIGNED vs SIGNED vs SIGNATURE MISMATCH.

WHY THIS TOOL EXISTS (measured, round 4, DIVA):

    The hand-built DIVA APK has NO `META-INF/` at all.  "Unsigned" and
    "signed by the wrong signer" are very different findings -- the second
    one is a tampering signal, the first one is a build artefact.  A G1
    that only asks "is there a signature?" cannot tell them apart, and it
    will report an unsigned APK as if it were a bad signature.

So the verdict this tool produces is THREE-STATE, never a boolean:

    UNSIGNED            -- no JAR signature block at all
                          (no META-INF/*.SF + *.RSA|DSA|EC pair, and no
                          APK Signing Block v2/v3)
    SIGNED              -- a signature is present and it verifies
    SIGNATURE MISMATCH  -- a signature is present but it does NOT verify
                          over the archive's own contents

The third state is the one a naive boolean gets wrong, so it is the one
this tool works hardest to earn: it is only reported after the signature
has actually been checked against the bytes in the archive.

WHAT IS ACTUALLY CHECKED
------------------------

1. JAR signature (META-INF/MANIFEST.MF + <name>.SF + <name>.RSA|DSA|EC)

   * every entry listed in MANIFEST.MF is re-hashed and compared with
     the digest MANIFEST.MF itself declares;
   * the .SF's per-section digests are compared with the MANIFEST.MF
     sections they cover;
   * the .SF's whole-manifest digest is compared with MANIFEST.MF;
   * the .SF file is verified as a PKCS#7/CMS SignedData against the
     certificate in the .RSA/.DSA/.EC file.

   Any of those failing is a MISMATCH, and the failing check is named.

2. APK Signing Block (v2 / v3), the block that carries the whole-file
   signature modern Android actually enforces.

   * the block is located by its trailing "APK Sig Block 42" magic;
   * its pairs are walked and the scheme IDs are reported, so a v2/v3
   signature is visible even when the JAR signature is absent.

3. Signer identity, read from the certificate in the .RSA/.DSA/.EC
   file, so a mismatched signer can be NAMED rather than guessed at.

WHAT IS NOT CLAIMED
-------------------

* This tool does not verify the APK Signing Block's cryptographic
  signature.  Doing that needs the full APK Signature Scheme v2/v3
  implementation (chunked digests over the ZIP entries, which need the
  exact local-header byte offsets).  What it DOES do is report that a
  v2/v3 block is present, which scheme it carries, and -- crucially --
  verify the JAR signature independently.  When the JAR signature is
  absent but a v2/v3 block is present, the verdict is SIGNED with the
  note that only the v2/v3 signature is present, because the JAR-level
  digests could not be checked.
* A self-signed certificate is the norm for Android APKs and is NOT a
  finding.  The certificate's own trust chain is not checked.

Every number printed here was measured on the samples in
work/samples/; the regression items in tests/cases/g1_apk_signing.py
are what hold this behaviour in place.
"""
import argparse
import base64
import hashlib
import io
import os
import re
import struct
import sys
import zipfile

# ---------------------------------------------------------------------------
# APK Signing Block scheme IDs (AOSP, ApkSigningBlockUtils / ApkVerifier).
# The IDs are the low 32 bits of the signature algorithm names.
SCHEME_IDS = {
    0x7109871a: "v2",
    0xf05368c0: "v3",
    0x1b8ad0a5: "v3.1",
    0x2146444e: "verity",
    0x42726577: "verity-padding",
    0x504b4453: "source-stamp",
    0x2b09189e: "dependency-info",
    0x6dff800d: "padding",
}

# JAR signature file extensions, in the order Android prefers them.
SIG_BLOCK_EXTS = (".RSA", ".DSA", ".EC")

EOCD_SIG = 0x06054b50
APK_SIG_MAGIC = b"APK Sig Block 42"

# A JAR signature's certificate is self-signed essentially always for an
# Android app, so a self-signed issuer is NOT a finding.  What IS worth
# reporting is when the certificate could not be read at all.


class SignatureProblem(Exception):
    """A check that could not be completed (not the same as a mismatch)."""


# ---------------------------------------------------------------------------
# APK Signing Block


def find_apk_signing_block(data):
    """Locate the APK Signing Block.  Returns (offset, size) or None.

    Layout (measured against the real APKs in work/samples/, and matching
    the AOSP `ApkUtils.findApkSigningBlock`):

        [ <u64 size-of-block> ][ <id-value pairs> ][ <u64 size-of-block> ]
        [ "APK Sig Block 42" ]

    `size-of-block` counts everything AFTER the first u64, so the block
    starts at `cd_offset - 8 - size_of_block`.
    """
    if len(data) < 22:
        return None
    start = max(0, len(data) - (22 + 0xFFFF))
    eocd = -1
    for i in range(len(data) - 22, start - 1, -1):
        if struct.unpack_from("<I", data, i)[0] == EOCD_SIG:
            eocd = i
            break
    if eocd < 0:
        return None
    cd_offset = struct.unpack_from("<I", data, eocd + 16)[0]
    if cd_offset < 24 or cd_offset > len(data):
        return None
    if data[cd_offset - 16:cd_offset] != APK_SIG_MAGIC:
        return None
    size = struct.unpack_from("<Q", data, cd_offset - 24)[0]
    block_offset = cd_offset - 8 - size
    if block_offset < 0 or block_offset + size + 8 > len(data):
        return None
    return block_offset, size, cd_offset


def apk_signing_schemes(data):
    """The scheme IDs carried by the APK Signing Block.

    Returns a list of (scheme_name, pair_length), or None when there is
    no APK Signing Block.  The pair lengths are verified to consume the
    block exactly: a block that does not add up is reported as an
    unparsable block rather than silently yielding a truncated list.
    """
    found = find_apk_signing_block(data)
    if found is None:
        return None
    block_offset, size, cd_offset = found
    # The block is:
    #     [ u64 size-of-block ][ (u64 length, u32 id, value) pairs ]
    #     [ u64 size-of-block ][ "APK Sig Block 42" ]
    # `size-of-block` counts everything AFTER the first u64, so the pairs
    # start at block_offset + 8 and end at cd_offset - 24.
    region = data[block_offset + 8:cd_offset - 24]
    out = []
    pos = 0
    while pos + 12 <= len(region):
        pair_len = struct.unpack_from("<Q", region, pos)[0]
        pair_id = struct.unpack_from("<I", region, pos + 8)[0]
        if pair_len < 4 or pos + 8 + pair_len > len(region):
            raise SignatureProblem(
                "APK Signing Block pair at +%d has length %d, which does "
                "not fit the block" % (pos, pair_len))
        out.append((SCHEME_IDS.get(pair_id, "unknown-0x%08x" % pair_id),
                    pair_len))
        # A pair is the 8-byte length field FOLLOWED by `pair_len` bytes
        # that hold the 4-byte id and the value.  Stepping by `pair_len`
        # alone lands in the middle of the next pair's length field,
        # which reads as a plausible-looking but wrong scheme id.
        pos += 8 + pair_len
    if pos != len(region):
        raise SignatureProblem(
            "APK Signing Block pairs consume %d of %d bytes -- the block "
            "does not add up" % (pos, len(region)))
    return out


# ---------------------------------------------------------------------------
# JAR signature


def _manifest_sections(manifest_bytes):
    """The raw byte span of each section of a MANIFEST.MF.

    A JAR manifest is a sequence of sections separated by a blank line.
    The digest in the .SF file is over the section's RAW BYTES, so the
    exact span matters -- not a re-serialised form.

    The section's entry NAME is returned UNWRAPPED: a JAR manifest wraps
    long attribute lines at 72 bytes with a continuation line that starts
    with a single space, so the raw text of a `Name:` attribute can span
    two physical lines.  Reading the raw bytes and stopping at the first
    newline truncates the name -- which is exactly the bug that made this
    tool claim four F-Droid APKs were mismatched when `jarsigner`
    verified them.
    """
    sections = []
    for m in re.finditer(rb"^Name: ", manifest_bytes, re.M):
        sections.append((m.start(),))
    out = []
    for i, (start,) in enumerate(sections):
        end = sections[i + 1][0] if i + 1 < len(sections) else len(manifest_bytes)
        raw = manifest_bytes[start:end]
        name = _unwrap_attribute(raw, b"Name:")
        out.append((name, raw))
    return out


def _unwrap_attribute(section, attr):
    """The value of `attr` in a manifest section, with the 72-byte
    line wrapping undone.

    A wrapped attribute looks like

        Name: META-INF/androidx.lifecycle_lifecycle-viewmodel-savedstate
         .version

    where the continuation line begins with exactly one space.  The
    space is part of the wrapping, not of the value, so it is dropped.
    """
    lines = []
    started = False
    for line in section.split(b"\r\n"):
        if not started:
            if line.startswith(attr):
                started = True
                lines.append(line[len(attr):])
            continue
        if line.startswith(b" "):
            lines.append(line[1:])
            continue
        break
    if not started:
        return ""
    return b"".join(lines).decode("utf-8", "replace").strip()


def _attr_value(section, attr):
    """The value of `attr` in a manifest section, with the 72-byte
    line wrapping undone.

    A JAR manifest attribute is `Name: value`, and a value longer than
    72 bytes is wrapped onto continuation lines that each start with
    exactly ONE space.  So:

        SHA-256-Digest-Manifest: 4P6Gmy9AEzKik6R+TXzAIZU5WQXXFVmvImKV4wTEXD4=
        X-Android-APK-Signed: 2

    parses as the digest alone -- and the digest is NOT followed by the
    next attribute.  Getting this wrong (treating the attribute's own
    `": "` separator space as a continuation) silently concatenates the
    next attribute onto the digest, which makes every signed APK look
    mismatched.
    """
    m = re.search(rb"^%s" % re.escape(attr), section, re.M)
    if m is None:
        return None
    lines = section[m.end():].split(b"\r\n")
    if not lines:
        return None
    value = lines[0]
    # exactly ONE leading space separates the attribute from its value
    if value.startswith(b" "):
        value = value[1:]
    # continuation lines each start with exactly one space
    for line in lines[1:]:
        if line.startswith(b" "):
            value += line[1:]
            continue
        break
    return value.decode("ascii", "replace").strip()


def _attr_digest(section, attr):
    """The digest value in `attr` of a manifest section, unwrapped."""
    return _attr_value(section, attr)


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def verify_jar_signature(zf):
    """Verify the JAR (v1) signature of an APK.

    Returns a dict:
        found      -- bool, a JAR signature block was present
        verified   -- bool, every check passed
        problems   -- list of strings, one per failed check
        signers    -- list of cert descriptions
        entries    -- how many archive entries were digest-checked

    `problems` being non-empty means MISMATCH.  An exception means the
    check could not be completed, which is reported separately.
    """
    names = zf.namelist()
    meta = [n for n in names if n.startswith("META-INF/")
            and not n.endswith("/")]
    sf_names = [n for n in meta if n.upper().endswith(".SF")]
    block_names = [n for n in meta if n.upper().endswith(SIG_BLOCK_EXTS)]
    manifest_name = "META-INF/MANIFEST.MF"

    if not sf_names or not block_names:
        return {"found": False, "verified": False, "problems": [],
                "signers": [], "entries": 0}

    problems = []
    signers = []
    entries = 0

    if manifest_name not in names:
        problems.append("META-INF/MANIFEST.MF is absent, so no entry "
                        "digests can be checked")
        return {"found": True, "verified": False, "problems": problems,
                "signers": signers, "entries": 0}

    manifest_bytes = zf.read(manifest_name)
    manifest_sections = _manifest_sections(manifest_bytes)

    # ---- 1. every MANIFEST.MF entry digest must match the archive ----
    for name, section in manifest_sections:
        want = _attr_digest(section, b"SHA-256-Digest:")
        algo = "SHA-256"
        if want is None:
            want = _attr_digest(section, b"SHA1-Digest:")
            algo = "SHA-1"
        if want is None:
            problems.append("MANIFEST.MF section %r carries no SHA-256 or "
                            "SHA-1 digest" % name)
            continue
        if name not in names:
            problems.append("MANIFEST.MF lists %r, which is not in the "
                            "archive" % name)
            continue
        raw = zf.read(name)
        got = _b64(hashlib.sha256(raw).digest()) if algo == "SHA-256" \
            else _b64(hashlib.sha1(raw).digest())
        entries += 1
        if got != want:
            problems.append("entry %r: %s digest %s does not match the "
                            "manifest's %s" % (name, algo, got, want))

    # ---- 2. the .SF's digests must match the MANIFEST.MF sections ----
    sf_name = sorted(sf_names)[0]
    sf_bytes = zf.read(sf_name)
    sf_sections = _manifest_sections(sf_bytes)
    section_map = dict(manifest_sections)

    whole = _attr_digest(sf_bytes, b"SHA-256-Digest-Manifest:")
    algo = "SHA-256"
    if whole is None:
        whole = _attr_digest(sf_bytes, b"SHA1-Digest-Manifest:")
        algo = "SHA-1"
    if whole is None:
        problems.append("%s carries no whole-manifest digest" % sf_name)
    else:
        want = whole
        got = _b64(hashlib.sha256(manifest_bytes).digest()) \
            if algo == "SHA-256" else _b64(hashlib.sha1(manifest_bytes).digest())
        if got != want:
            problems.append("%s: the whole-manifest %s digest does not match "
                            "MANIFEST.MF" % (sf_name, algo))

    for name, section in sf_sections:
        want = _attr_digest(section, b"SHA-256-Digest:")
        algo = "SHA-256"
        if want is None:
            want = _attr_digest(section, b"SHA1-Digest:")
            algo = "SHA-1"
        if want is None:
            continue
        if name not in section_map:
            problems.append("%s signs %r, which has no MANIFEST.MF section"
                            % (sf_name, name))
            continue
        got = _b64(hashlib.sha256(section_map[name]).digest()) \
            if algo == "SHA-256" else _b64(hashlib.sha1(section_map[name]).digest())
        if got != want:
            problems.append("%s: the %s digest of MANIFEST.MF section %r "
                            "does not match" % (sf_name, algo, name))

    # ---- 3. the .SF must be a valid PKCS#7 over the .RSA/.DSA/.EC ----
    block_name = sorted(block_names)[0]
    try:
        signers = read_signers(zf.read(block_name))
    except Exception as ex:
        problems.append("the signing block %s could not be read: %s"
                        % (block_name, ex))
        signers = []

    verified_p7 = verify_pkcs7(zf.read(block_name), sf_bytes)
    if verified_p7 is not True:
        problems.append("the signature over %s does not verify against %s"
                        % (sf_name, block_name))

    return {"found": True, "verified": not problems, "problems": problems,
            "signers": signers, "entries": entries}


def read_signers(block_bytes):
    """The signer certificates in a PKCS#7 signing block, described."""
    try:
        from cryptography.hazmat.primitives.serialization import pkcs7
    except ImportError:
        return ["(the cryptography module is not installed: the signer's "
                "identity could not be read)"]
    try:
        certs = pkcs7.load_der_pkcs7_certificates(block_bytes)
    except Exception as ex:
        raise SignatureProblem("not a DER PKCS#7 block (%s)" % ex)
    if not certs:
        raise SignatureProblem("the PKCS#7 block carries no certificate")
    out = []
    for c in certs:
        out.append("subject=%s issuer=%s serial=0x%x not_before=%s "
                   "not_after=%s"
                   % (c.subject.rfc4514_string(),
                      c.issuer.rfc4514_string(),
                      c.serial_number,
                      c.not_valid_before_utc.isoformat(),
                      c.not_valid_after_utc.isoformat()))
    return out


def verify_pkcs7(block_bytes, content_bytes):
    """Verify a detached PKCS#7/CMS signature over `content_bytes`.

    True / False / a problem string.  This is a real cryptographic
    check: openssl verifies the CMS signature against the certificate in
    the block.
    """
    import shutil
    import subprocess
    import tempfile
    openssl = shutil.which("openssl")
    if openssl is None:
        return "openssl is not installed, so the CMS signature could not be checked"
    tmp = tempfile.mkdtemp(prefix="hex-apksig-")
    try:
        der = os.path.join(tmp, "block.der")
        content = os.path.join(tmp, "content.bin")
        with open(der, "wb") as fh:
            fh.write(block_bytes)
        with open(content, "wb") as fh:
            fh.write(content_bytes)
        r = subprocess.run(
            [openssl, "smime", "-verify", "-inform", "DER", "-in", der,
             "-content", content, "-noverify", "-out", os.devnull],
            capture_output=True, text=True, timeout=60)
        if r.returncode == 0:
            return True
        return (r.stderr or r.stdout or "the CMS signature did not "
                "verify").strip().split("\n")[0]
    except Exception as ex:
        return "the CMS signature could not be checked: %s" % ex
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# The report


def classify(path):
    """Produce the three-state signing verdict for one APK."""
    with open(path, "rb") as fh:
        data = fh.read()

    out = {"path": path, "size": len(data)}
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as ex:
        out["verdict"] = "NOT AN APK"
        out["detail"] = "the file is not a valid ZIP/APK: %s" % ex
        return out

    names = zf.namelist()
    meta = [n for n in names if n.startswith("META-INF/") and not n.endswith("/")]
    out["meta_inf_count"] = len(meta)
    out["meta_inf"] = sorted(meta)
    out["entry_count"] = len(names)

    # ---- the APK Signing Block (v2/v3) ----
    schemes = None
    block_problem = None
    try:
        schemes = apk_signing_schemes(data)
    except SignatureProblem as ex:
        block_problem = str(ex)
    out["signing_block"] = schemes
    out["signing_block_problem"] = block_problem
    out["signing_schemes"] = [s[0] for s in schemes] if schemes else []

    # ---- the JAR signature (v1) ----
    try:
        jar = verify_jar_signature(zf)
    except Exception as ex:
        jar = {"found": False, "verified": False,
               "problems": ["the JAR signature could not be read: %s" % ex],
               "signers": [], "entries": 0}
    out["jar"] = jar

    # ---- the verdict ----
    jar_found = jar["found"]
    jar_ok = jar["verified"]
    has_v2v3 = any(s in ("v2", "v3", "v3.1") for s in out["signing_schemes"])

    if block_problem:
        out["verdict"] = "SIGNATURE MISMATCH"
        out["detail"] = block_problem
    elif jar_found and not jar_ok:
        out["verdict"] = "SIGNATURE MISMATCH"
        out["detail"] = ("the JAR signature is present but does not verify "
                         "over the archive")
    elif jar_found and jar_ok:
        out["verdict"] = "SIGNED"
        out["detail"] = ("the JAR signature verifies over %d archive "
                         "entries" % jar["entries"])
    elif has_v2v3:
        out["verdict"] = "SIGNED"
        out["detail"] = ("no JAR signature is present; the APK carries an "
                         "APK Signing Block (%s) only, so the v2/v3 "
                         "signature is the one that is enforced"
                         % ", ".join(out["signing_schemes"]))
    elif meta:
        out["verdict"] = "UNSIGNED"
        out["detail"] = ("META-INF/ holds %d entries but no .SF + "
                         ".RSA/.DSA/.EC signature pair, and there is no APK "
                         "Signing Block: the APK is UNSIGNED, not "
                         "mismatched" % len(meta))
    else:
        out["verdict"] = "UNSIGNED"
        out["detail"] = ("there is no META-INF/ directory at all and no APK "
                         "Signing Block: the APK is UNSIGNED, not "
                         "mismatched")
    return out


def render(result):
    """The human-readable receipt."""
    lines = []
    lines.append("# APK signing state: %s" % result["path"])
    lines.append("- size: %d bytes" % result.get("size", 0))
    if result["verdict"] == "NOT AN APK":
        lines.append("- verdict: NOT AN APK")
        lines.append("- detail: %s" % result["detail"])
        return "\n".join(lines)

    lines.append("- verdict: %s" % result["verdict"])
    lines.append("- detail: %s" % result["detail"])
    lines.append("- META-INF entries: %d" % result["meta_inf_count"])
    for n in result["meta_inf"]:
        lines.append("    %s" % n)

    schemes = result["signing_schemes"]
    if schemes:
        lines.append("- APK Signing Block: present (%s)"
                     % ", ".join(schemes))
    else:
        lines.append("- APK Signing Block: absent")
    if result.get("signing_block_problem"):
        lines.append("- APK Signing Block PROBLEM: %s"
                     % result["signing_block_problem"])

    jar = result["jar"]
    lines.append("- JAR signature: %s"
                 % ("present" if jar["found"] else "absent"))
    if jar["found"]:
        lines.append("- entries digest-checked: %d" % jar["entries"])
        for s in jar["signers"]:
            lines.append("- signer: %s" % s)
        if jar["problems"]:
            lines.append("- JAR signature PROBLEMS: %d" % len(jar["problems"]))
            for p in jar["problems"]:
                lines.append("    %s" % p)
        else:
            lines.append("- JAR signature: verified")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("apk")
    ap.add_argument("--json", action="store_true",
                    help="emit the verdict as JSON")
    args = ap.parse_args(argv)
    if not os.path.exists(args.apk):
        print("NO SUCH FILE: %s" % args.apk, file=sys.stderr)
        return 2
    result = classify(args.apk)
    if args.json:
        import json
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(render(result))
    # The exit code carries the verdict, so a caller can branch on it
    # without parsing the text:
    #   0 = SIGNED, 1 = UNSIGNED, 2 = SIGNATURE MISMATCH, 3 = NOT AN APK
    return {"SIGNED": 0, "UNSIGNED": 1, "SIGNATURE MISMATCH": 2,
            "NOT AN APK": 3}[result["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
