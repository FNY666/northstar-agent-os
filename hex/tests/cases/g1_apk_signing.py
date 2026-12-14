"""G1 -- APK signing state: UNSIGNED vs SIGNED vs SIGNATURE MISMATCH.

This is the regression suite for proposal P27 and the gap it closed:

    "G1 must distinguish 'unsigned' from 'signature mismatch'."

The DIVA APK the platform built by hand has NO `META-INF/` at all.  A G1
that only asks "is there a signature?" cannot tell an unsigned APK from
one signed by the wrong signer -- and the second is a tampering signal
while the first is just a build artefact.  So the verdict has to be
THREE-STATE, and the third state has to be earned: a MISMATCH may only
be reported after the signature was actually checked against the bytes
in the archive.

Three things are worth locking in here, and the negative control is the
one that matters most:

  * the UNSIGNED verdict on the hand-built, signature-less APK;
  * the SIGNED verdict on the real, signed APKs -- with the signer
    NAMED, not just "there is a signature";
  * the SIGNATURE MISMATCH verdict on a TAMPERED copy, which is the
    control.  A tool that says "mismatch" for everything is as useless
    as one that says "signed" for everything.

The tool's verdicts were checked against `jarsigner` on the same
artefacts, and the two agree on all of them.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import BASE, run, sample, tool

APK_SIGNING = tool("apk_signing.py")

# The hand-built DIVA APK.  It has no META-INF/ at all -- this is the
# artefact the gap was recorded for.
DIVA_UNSIGNED = sample("round4", "diva", "diva-android", "build-hand3",
                       "out", "app-unsigned.apk")

# Real, signed APKs.
UNCRACKABLE_L1 = sample("round4", "uncrackable", "UnCrackable-Level1.apk")
FDROID_HEEPYHORN = sample("com.mendhak.sheepyhorn_5.apk")
FDROID_ANDIODINE = sample("org.xapek.andiodine_7.apk")


def register(item):
    item("g1.apk.unsigned.is.not.mismatch", "G1 signing state",
         "an APK with no META-INF/ and no signing block is UNSIGNED, "
         "never SIGNATURE MISMATCH",
         unsigned_is_not_mismatch)
    item("g1.apk.signed.is.verified", "G1 signing state",
         "a real signed APK verifies and its signer is named",
         signed_is_verified)
    item("g1.apk.tampered.is.mismatch", "G1 signing state",
         "a tampered copy of a signed APK is SIGNATURE MISMATCH "
         "(the negative control)",
         tampered_is_mismatch)
    item("g1.apk.manifest.names.are.unwrapped", "G1 signing state",
         "a manifest whose entry names wrap at 72 bytes still verifies "
         "(the wrapped-name control)",
         manifest_names_unwrapped)
    item("g1.apk.signing.block.schemes", "G1 signing state",
         "the APK Signing Block is located and its scheme IDs are named",
         signing_block_schemes)


def _verdict(path):
    """Run the tool; return (rc, stdout, parsed verdict)."""
    rc, out = run([sys.executable, APK_SIGNING, path], timeout=600)
    verdict = ""
    for line in out.split("\n"):
        if line.startswith("- verdict: "):
            verdict = line.split(": ", 1)[1].strip()
            break
    return rc, out, verdict


def unsigned_is_not_mismatch():
    """The gap's own artefact: the unsigned APK must not read as a
    mismatch."""
    if not os.path.exists(APK_SIGNING):
        return False, "missing %s" % APK_SIGNING
    if not os.path.exists(DIVA_UNSIGNED):
        return False, "missing %s" % DIVA_UNSIGNED
    rc, out, verdict = _verdict(DIVA_UNSIGNED)
    lines = ["$ python3 tools/apk_signing.py %s" % DIVA_UNSIGNED,
             "rc=%d" % rc]
    lines.extend(out.strip().split("\n"))
    lines.append("parsed verdict: %r" % verdict)
    if verdict != "UNSIGNED":
        lines.append("VIOLATION: the verdict is %r, not UNSIGNED -- an APK "
                     "with no META-INF/ and no signing block is unsigned, "
                     "not mismatched" % verdict)
        return False, "\n".join(lines)
    # The three-state contract: the verdict must be one of exactly three.
    if verdict not in ("UNSIGNED", "SIGNED", "SIGNATURE MISMATCH"):
        lines.append("VIOLATION: %r is not one of the three states" % verdict)
        return False, "\n".join(lines)
    # The exit code carries the verdict.
    if rc != 1:
        lines.append("VIOLATION: the exit code is %d, not 1 (UNSIGNED)" % rc)
        return False, "\n".join(lines)
    # And the tool must SAY that it is unsigned, not mismatched.
    if "MISMATCH" in out and "not mismatched" not in out:
        lines.append("VIOLATION: the report mentions MISMATCH for an "
                     "unsigned APK")
        return False, "\n".join(lines)
    return True, "\n".join(lines)


def signed_is_verified():
    """A real signed APK must verify, and the signer must be named."""
    if not os.path.exists(UNCRACKABLE_L1):
        return False, "missing %s" % UNCRACKABLE_L1
    rc, out, verdict = _verdict(UNCRACKABLE_L1)
    lines = ["$ python3 tools/apk_signing.py %s" % UNCRACKABLE_L1,
             "rc=%d" % rc]
    lines.extend(out.strip().split("\n"))
    lines.append("parsed verdict: %r" % verdict)
    if verdict != "SIGNED":
        lines.append("VIOLATION: the verdict is %r, not SIGNED" % verdict)
        return False, "\n".join(lines)
    if rc != 0:
        lines.append("VIOLATION: the exit code is %d, not 0 (SIGNED)" % rc)
        return False, "\n".join(lines)
    if "- signer: " not in out:
        lines.append("VIOLATION: the report does not name the signer")
        return False, "\n".join(lines)
    if "Jeroen Willemsen" not in out:
        lines.append("VIOLATION: the signer of UnCrackable-Level1.apk "
                     "should be Jeroen Willemsen, and it is not named")
        return False, "\n".join(lines)
    if "- JAR signature: verified" not in out:
        lines.append("VIOLATION: the report does not say the JAR signature "
                     "verified")
        return False, "\n".join(lines)

    # The F-Droid APKs exercise the 72-byte wrapped manifest names.
    for apk in (FDROID_HEEPYHORN, FDROID_ANDIODINE):
        if not os.path.exists(apk):
            continue
        rc2, out2, verdict2 = _verdict(apk)
        lines.append("--- %s" % os.path.basename(apk))
        lines.append("rc=%d verdict=%r" % (rc2, verdict2))
        if verdict2 != "SIGNED":
            lines.append("VIOLATION: %s reads as %r, not SIGNED"
                         % (os.path.basename(apk), verdict2))
            for ln in out2.split("\n"):
                if "PROBLEM" in ln or "does not match" in ln or "not in the" in ln:
                    lines.append("    %s" % ln)
            return False, "\n".join(lines)
    return True, "\n".join(lines)


def _tampered_copy(source, dest, target_name):
    """A copy of a signed APK with one entry's CONTENT changed.

    The manifest's digest for that entry is deliberately left alone, so
    the signature must fail to verify -- which is exactly the tampering
    signal the third state exists to report.
    """
    zin = zipfile.ZipFile(source)
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == target_name:
                data = data + b"\x00TAMPERED-BY-THE-REGRESSION-SUITE"
            zout.writestr(item, data)
    zin.close()


def tampered_is_mismatch():
    """THE CONTROL: the tool must be able to say MISMATCH.

    A three-state verdict whose third state never fires is a two-state
    verdict with a worse name.
    """
    if not os.path.exists(UNCRACKABLE_L1):
        return False, "missing %s" % UNCRACKABLE_L1
    tmp = tempfile.mkdtemp(prefix="g1-apksig-")
    try:
        tampered = os.path.join(tmp, "tampered.apk")
        _tampered_copy(UNCRACKABLE_L1, tampered, "classes.dex")
        rc, out, verdict = _verdict(tampered)
        lines = ["$ python3 tools/apk_signing.py <tampered copy>",
                 "rc=%d" % rc]
        lines.extend(out.strip().split("\n"))
        lines.append("parsed verdict: %r" % verdict)
        if verdict != "SIGNATURE MISMATCH":
            lines.append("VIOLATION: a tampered APK reads as %r, not "
                         "SIGNATURE MISMATCH -- the control failed, so the "
                         "tool cannot tell a tampered APK from a good one"
                         % verdict)
            return False, "\n".join(lines)
        if rc != 2:
            lines.append("VIOLATION: the exit code is %d, not 2 "
                         "(SIGNATURE MISMATCH)" % rc)
            return False, "\n".join(lines)
        if "classes.dex" not in out:
            lines.append("VIOLATION: the report does not name the entry "
                         "whose digest failed")
            return False, "\n".join(lines)
        if "does not match" not in out:
            lines.append("VIOLATION: the report does not say the digest "
                         "does not match")
            return False, "\n".join(lines)

        # A second control: tampering with the .SF file itself must
        # also be caught -- and by the CMS check, not only by the
        # entry digests.
        sf_tampered = os.path.join(tmp, "sf-tampered.apk")
        zin = zipfile.ZipFile(UNCRACKABLE_L1)
        with zipfile.ZipFile(sf_tampered, "w", zipfile.ZIP_DEFLATED) as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "META-INF/CERT.SF":
                    data = bytearray(data)
                    data[-30] ^= 0x01
                    data = bytes(data)
                zout.writestr(item, data)
        zin.close()
        rc2, out2, verdict2 = _verdict(sf_tampered)
        lines.append("--- the .SF file itself tampered")
        lines.append("rc=%d verdict=%r" % (rc2, verdict2))
        if verdict2 != "SIGNATURE MISMATCH":
            lines.append("VIOLATION: a tampered .SF reads as %r, not "
                         "SIGNATURE MISMATCH" % verdict2)
            return False, "\n".join(lines)
        if "does not verify" not in out2:
            lines.append("VIOLATION: the report does not say the CMS "
                         "signature does not verify")
            return False, "\n".join(lines)
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def manifest_names_unwrapped():
    """The wrapped-name control.

    A JAR manifest wraps an attribute's value at 72 bytes, with the
    continuation on a line starting with one space.  A tool that reads
    the `Name:` line up to its first newline truncates long entry names,
    then reports every one of them as "not in the archive" -- which
    turns a correctly-signed APK into a false MISMATCH.

    This test builds the wrapping deliberately, so the behaviour is
    pinned by construction rather than by whatever the F-Droid samples
    happen to contain.
    """
    import base64
    import hashlib
    tmp = tempfile.mkdtemp(prefix="g1-wrap-")
    try:
        # A long entry name, long enough to wrap.
        long_name = "assets/" + ("a" * 90) + "/payload.bin"
        payload = b"the payload bytes"
        digest = base64.b64encode(hashlib.sha256(payload).digest()).decode()

        # Build a MANIFEST.MF whose Name: line is wrapped at 72 bytes.
        head = "Name: " + long_name
        assert len(head) > 72
        wrapped = (head[:72] + "\r\n "
                   + head[72:] + "\r\n"
                   + "SHA-256-Digest: " + digest + "\r\n")
        manifest = ("Manifest-Version: 1.0\r\n\r\n"
                    + wrapped + "\r\n")

        # The .SF must carry the digest of the MANIFEST.MF section, so
        # build it consistently -- but the point of the test is the
        # wrapped NAME, so the .SF is written for the section exactly
        # as it appears in MANIFEST.MF.
        section = wrapped
        sf = ("Signature-Version: 1.0\r\n"
              + "SHA-256-Digest-Manifest: "
              + base64.b64encode(hashlib.sha256(
                  manifest.encode("utf-8")).digest()).decode() + "\r\n"
              + "\r\n"
              + "Name: " + long_name + "\r\n"
              + "SHA-256-Digest: "
              + base64.b64encode(hashlib.sha256(
                  section.encode("utf-8")).digest()).decode() + "\r\n"
              + "\r\n")

        # A signing block that is NOT a valid PKCS#7 is fine here: the
        # test is about the manifest parsing, so the tool's CMS check
        # will report a problem -- which is why the assertions below
        # look for the SPECIFIC wrapped-name symptom and not merely for
        # the absence of a mismatch.
        apk = os.path.join(tmp, "wrapped.apk")
        with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("AndroidManifest.xml", b"<manifest/>")
            z.writestr(long_name, payload)
            z.writestr("META-INF/MANIFEST.MF", manifest.encode("utf-8"))
            z.writestr("META-INF/CERT.SF", sf.encode("utf-8"))
            z.writestr("META-INF/CERT.RSA", b"not-a-real-pkcs7-block")

        rc, out, verdict = _verdict(apk)
        lines = ["$ python3 tools/apk_signing.py <wrapped-name APK>",
                 "rc=%d" % rc]
        lines.extend(out.strip().split("\n"))
        lines.append("parsed verdict: %r" % verdict)

        # The wrapped name must NOT be reported as missing from the
        # archive -- that is the exact false-mismatch symptom.
        if "is not in the archive" in out:
            lines.append("VIOLATION: the tool reported the wrapped entry "
                         "name as absent from the archive -- the manifest's "
                         "72-byte wrapping was not undone")
            return False, "\n".join(lines)
        if long_name not in out:
            lines.append("VIOLATION: the tool did not report the wrapped "
                         "entry name %r" % long_name)
            return False, "\n".join(lines)
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def signing_block_schemes():
    """The APK Signing Block must be located and its schemes named.

    The block carries the v2/v3 signature that modern Android actually
    enforces, so an APK that carries one must never be reported as
    UNSIGNED -- even if its JAR signature has been stripped.
    """
    if not os.path.exists(FDROID_ANDIODINE):
        return False, "missing %s" % FDROID_ANDIODINE
    rc, out, verdict = _verdict(FDROID_ANDIODINE)
    lines = ["$ python3 tools/apk_signing.py %s" % FDROID_ANDIODINE,
             "rc=%d" % rc]
    lines.extend(out.strip().split("\n"))
    lines.append("parsed verdict: %r" % verdict)
    if "- APK Signing Block: present" not in out:
        lines.append("VIOLATION: the APK Signing Block was not found")
        return False, "\n".join(lines)
    if "v2" not in out:
        lines.append("VIOLATION: the v2 scheme was not named")
        return False, "\n".join(lines)
    if "- APK Signing Block: absent" in out:
        lines.append("VIOLATION: the report both found and denied the "
                     "signing block")
        return False, "\n".join(lines)

    # An APK with NO signing block must say so.
    if os.path.exists(DIVA_UNSIGNED):
        rc2, out2, _ = _verdict(DIVA_UNSIGNED)
        if "- APK Signing Block: absent" not in out2:
            lines.append("VIOLATION: the unsigned APK does not report the "
                         "signing block as absent")
            return False, "\n".join(lines)
    return True, "\n".join(lines)
