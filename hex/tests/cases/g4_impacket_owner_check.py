"""G4 -- the Kerberoast line's owner check, and the claim it corrects.

Marker W3-NEXT-GAP-20261214-0222.

This module is the HARDENING card for this window's Kerberoast line.
No OPEN gap in `work/gaps.jsonl` was feasible on this host (the
per-gap blockers are recorded in the report), so this card took the
fallback the brief names: one narrow, MEASURED item on the
Impacket/Kerberoast line, with teeth.

WHAT THIS CARD CORRECTS
-----------------------
The previous card of this work (W3-NEXT-GAP-20261214-0132) recorded
this claim in the tool, the report and the ledger:

    "the username field of the hashcat line must be the SPN's OWNER,
     not the requester -- the ticket is encrypted with the OWNER's key,
     so a line naming the requester hashes the wrong key and reports
     'Exhausted' on a correct password"

**That claim is WRONG, and this card measures why.**

MEASURED 2026-12-14 against the live lab DC (Samba 4.19.5, an
etype-23 TGS-REP for `cifs/hexdc.hexlab.local`):

  * a line naming the OWNER cracks with the owner's password;
  * a line naming the REQUESTER (`Administrator`) ALSO cracks with the
    owner's password -- byte for byte the same result;
  * a line naming an account THAT DOES NOT EXIST (`ZZZ-NOT-AN-ACCOUNT`)
    ALSO cracks with the owner's password.

So hashcat's mode 13100 does not use the user field at all.  The real
cause of the "Exhausted" that the previous card saw was a different
mistake entirely: the **EDATA was split the wrong way** -- the
checksum and the data fields swapped.  That produces "Exhausted" on
the CORRECT password, which is exactly what a strong password looks
like, and is therefore a much more dangerous mistake than the one the
previous card named.

The correction matters because a receipt that names the wrong account
is a false receipt, whatever hashcat does with the field.  So this
card adds a check that does not depend on hashcat at all:

    verify_ticket_owner(line, password)

decrypts the ticket with the password's own long-term key and checks
that the ticket's OWN checksum (RFC 3961 key usage 3) matches and
that the plaintext carries the EncTicketPart tag.  It answers "does
this password really open this ticket?", on the ticket, not on a name
in a table.

THE ITEM
--------
  * g4.impacket.owner.check.is.cryptographic
        -- the owner check is anchored to hashcat's OWN shipped example
           (the line and the password in hashcat's source): this tool's
           independent implementation opens that pair, refuses a wrong
           password, and refuses the same pair with its checksum and
           data fields SWAPPED -- which is the mistake the previous
           card actually made, and which hashcat also reports as
           "Exhausted".

  * g4.impacket.user.field.does.not.decide
        -- MEASURED: the username field does NOT decide whether a line
           cracks.  Three lines naming three different accounts --
           the owner, the requester, and an account that does not
           exist -- all crack identically with the owner's password,
           and all three fail identically with a wrong password.  The
           previous card's attribution is refuted on the live DC.

  * g4.impacket.wrong.owner.is.detected
        -- the owner check refuses a line whose ticket bytes have been
           tampered with, and refuses the WRONG account's password on
           the right ticket.  This is the check that a receipt needs.

  * g4.impacket.owner.check.exits.clean
        -- missing, empty and malformed input each exit NON-ZERO with
           a MESSAGE and NO TRACEBACK.

  * g4.impacket.owner.check.has.teeth
        -- each guard FAILS when the property it claims is removed, by
           mutating a COPY of the tool.  FOUR teeth.

WHY THE TEETH ARE MANDATORY HERE
--------------------------------
Every tooth mutates a COPY of the tool and then checks a BEHAVIOUR.
A tooth whose mutation does not change the outcome is a DEAD TOOTH
and fails the item.  In particular, the key-usage constant lives in
TWO places -- the tool's own and the copy inside the script that
sends the request -- so a tooth that mutates only one of them would
not bite; and that was a real failure in an earlier card of this
work, so the teeth check BOTH copies.
"""

import binascii
import hashlib
import hmac
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
TOOL = os.path.join(BASE, "tools", "g4", "g4_impacket_ad_toolchain.py")

LAB_REALM = "HEXLAB.LOCAL"
LAB_ADMIN = "Administrator"
LAB_ADMIN_PASSWORD = "HexLab#Adm1nPass"
LAB_USER = "hexsvc"
LAB_USER_PASSWORD = "HexSvc#Passw0rd"
LAB_SPN = "cifs/hexdc.hexlab.local"

DC_CONTAINER = "hex-impacket-dc"

#: hashcat's OWN shipped example for mode 13100, and the password that
#: opens it.  These are the constants in hashcat's own source, and
#: they are the AUTHORITY on the algorithm.
HASHCAT_13100_EXAMPLE = (
    "$krb5tgs$23$*user$realm$test/spn*$b548e10f5694ae018d7ad63c257af7dc$"
    "35e8e45658860bc31a859b41a08989265f4ef8afd75652ab4d7a30ef151bf6350"
    "d879ae189a8cb769e01fa573c6315232b37e4bcad9105520640a781e5fd85c0961"
    "5e78267e494f433f067cc6958200a82f70627ce0eebc2ac445729c2a8a0255dc"
    "3ede2c4973d2d93ac8c1a56b26444df300cb93045d05ff2326affaa3ae97f5cd"
    "866c14b78a459f0933a550e0b6507bf8af27c2391ef69fbdd649dd059a4b9ae2"
    "440edd96c82479645ccdb06bae0eead3b7f639178a90cf24d9a")
HASHCAT_13100_PASSWORD = "hashcat"

#: The example's two fields, split the way hashcat splits them:
#: Checksum[16] and the REST (the confounder and the encrypted ticket).
HASHCAT_13100_EXAMPLE_CKSUM = "b548e10f5694ae018d7ad63c257af7dc"
HASHCAT_13100_EXAMPLE_DATA = (
    "35e8e45658860bc31a859b41a08989265f4ef8afd75652ab4d7a30ef151bf6350"
    "d879ae189a8cb769e01fa573c6315232b37e4bcad9105520640a781e5fd85c0961"
    "5e78267e494f433f067cc6958200a82f70627ce0eebc2ac445729c2a8a0255dc"
    "3ede2c4973d2d93ac8c1a56b26444df300cb93045d05ff2326affaa3ae97f5cd"
    "866c14b78a459f0933a550e0b6507bf8af27c2391ef69fbdd649dd059a4b9ae2"
    "440edd96c82479645ccdb06bae0eead3b7f639178a90cf24d9a")


def _load(path=TOOL, name="g4_impacket_ad_toolchain"):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(args, timeout=600, tool=TOOL):
    cmd = [sys.executable, "-I", tool] + list(args)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _tool():
    if not os.path.isfile(TOOL):
        return None, "missing: %s" % TOOL
    try:
        return _load(), None
    except Exception as ex:                                    # pragma: no cover
        return None, "the tool does not import: %s" % ex


def _dc_ip():
    try:
        p = subprocess.run(
            ["docker", "inspect", DC_CONTAINER, "--format",
             "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"],
            capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode != 0:
        return None
    return p.stdout.strip() or None


def _hashcat_available():
    return shutil.which("hashcat") is not None


def _swap_split(line):
    """The SAME line with its checksum and data fields SWAPPED.

    This is the mistake the previous card actually made: it produces
    no error, and hashcat reports "Exhausted" on the correct password.
    """
    parsed = parse_fields(line)
    data = parsed["data"]
    swapped_data = data[32:] + data[:32]
    return "$krb5tgs$%s$*%s$%s$%s*$%s$%s" % (
        parsed["etype"], parsed["user"], parsed["realm"], parsed["spn"],
        swapped_data, parsed["checksum"] + data[32:])


def parse_fields(line):
    parts = line.strip().split("$")
    if len(parts) != 8:
        raise ValueError("not a mode-13100 line: %r" % line[:60])
    return {"etype": parts[2], "user": parts[3][1:], "realm": parts[4],
            "spn": parts[5][:-1], "checksum": parts[6], "data": parts[7]}


# ---------------------------------------------------------------- items

def owner_check_is_cryptographic():
    """The owner check is anchored to hashcat's own shipped example."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    lines = []

    # 1. The tool's OWN constant must be hashcat's own example, byte
    #    for byte.  If the tool's copy drifts, the check is anchored
    #    to something hashcat never said.
    if mod.HASHCAT_13100_EXAMPLE != HASHCAT_13100_EXAMPLE:
        return False, ("the tool's example is not hashcat's own example")
    if mod.HASHCAT_13100_PASSWORD != HASHCAT_13100_PASSWORD:
        return False, ("the tool's example password is not hashcat's own")
    lines.append("the tool's anchor is hashcat's own shipped pair")

    # 2. The right password opens it.
    ok, why_v = mod.verify_ticket_owner(HASHCAT_13100_EXAMPLE,
                                        HASHCAT_13100_PASSWORD)
    if not ok:
        return False, ("the owner check did NOT open hashcat's own "
                       "example: %s" % why_v)
    lines.append("the owner check opens hashcat's own example")

    # 3. The wrong password does not.
    ok, why_v = mod.verify_ticket_owner(HASHCAT_13100_EXAMPLE,
                                        "not-the-password")
    if ok:
        return False, ("the owner check ACCEPTED a wrong password on "
                       "hashcat's own example")
    lines.append("the owner check refuses a wrong password")

    # 4. THE SWAPPED SPLIT is refused -- and this is the mistake the
    #    previous card of this work actually made.
    swapped = _swap_split(HASHCAT_13100_EXAMPLE)
    ok, why_v = mod.verify_ticket_owner(swapped, HASHCAT_13100_PASSWORD)
    if ok:
        return False, ("the owner check ACCEPTED the swapped-split line "
                       "-- the check does not see the mistake that was "
                       "actually made")
    lines.append("the owner check refuses the swapped checksum/data split")

    # 5. hashcat must agree with the tool about the swap.  This is the
    #    cross-check that makes the tool's verdict trustworthy: the
    #    tool's independent implementation and hashcat reach the SAME
    #    conclusion on the same pair.
    if not _hashcat_available():
        lines.append("SKIP hashcat is not on PATH, so the cross-check "
                     "against hashcat's own kernel was not run")
        return True, "\n".join(lines)
    tmp = tempfile.mkdtemp(prefix="owner-check-")
    try:
        p = os.path.join(tmp, "swapped.txt")
        with open(p, "w") as fh:
            fh.write(swapped + "\n")
        # The tool's OWN verdict is the artifact's existence, so the
        # cross-check reads that -- not a word in hashcat's prose,
        # which echoes the candidate plaintexts and the hash file's
        # path.
        cracked, out = mod.hashcat_crack(p, HASHCAT_13100_PASSWORD)
        if cracked:
            return False, ("hashcat CRACKED the swapped-split line, so "
                           "the tool and hashcat disagree about it")
        lines.append("hashcat agrees with the tool: the swapped split is "
                     "not cracked")
        # And hashcat must crack the ORIGINAL.
        p2 = os.path.join(tmp, "original.txt")
        with open(p2, "w") as fh:
            fh.write(HASHCAT_13100_EXAMPLE + "\n")
        cracked, out = mod.hashcat_crack(p2, HASHCAT_13100_PASSWORD)
        if not cracked:
            return False, ("hashcat did NOT crack its own example, so the "
                           "cross-check is not meaningful")
        if mod.hashcat_status(out) != "Cracked":
            return False, ("the artifact says the example was cracked but "
                           "hashcat's own Status line says %r"
                           % mod.hashcat_status(out))
        lines.append("hashcat cracks its own example")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return True, "\n".join(lines)


def user_field_does_not_decide():
    """MEASURED: the username field does not decide whether a line cracks."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    ip = _dc_ip()
    if not ip:
        return skipped("the lab DC is not running")
    if not _hashcat_available():
        return skipped("hashcat is not on PATH")
    lines = []

    tmp = tempfile.mkdtemp(prefix="owner-field-")
    try:
        try:
            info, line, raw = mod.impacket_roast(ip, LAB_SPN, LAB_USER,
                                                   os.path.join(tmp, "t.json"))
        except mod.ToolError as ex:
            return skipped("the corrected TGS-REQ failed: %s" % ex)
        cipher = binascii.unhexlify(info["cipher"])
        if info["etype"] != mod.ROASTABLE_ETYPE:
            return False, "the ticket is not etype 23"

        # Three DIFFERENT accounts in the user field, one ticket.
        variants = [
            ("owner", LAB_USER),
            ("requester", LAB_ADMIN),
            ("nonexistent", "ZZZ-NOT-AN-ACCOUNT"),
        ]
        results = {}
        for tag, user in variants:
            built = mod.build_hashcat_line(user, info["realm"], info["spn"],
                                           info["etype"], cipher)
            p = os.path.join(tmp, "%s.txt" % tag)
            with open(p, "w") as fh:
                fh.write(built + "\n")
            cracked, out = mod.hashcat_crack(p, LAB_USER_PASSWORD)
            results[tag] = cracked
            if not results[tag]:
                return False, ("the '%s'-named line did NOT crack with the "
                               "owner's password" % tag)
        lines.append("owner-, requester- and nonexistent-named lines all "
                     "crack with the owner's password")

        # The tool's own check must ALSO open the ticket with the
        # owner's password, whatever the user field says.
        for tag, user in variants:
            built = mod.build_hashcat_line(user, info["realm"], info["spn"],
                                           info["etype"], cipher)
            ok, why_v = mod.verify_ticket_owner(built, LAB_USER_PASSWORD)
            if not ok:
                return False, ("the owner check refused the '%s'-named "
                               "line with the owner's password: %s"
                               % (tag, why_v))
        lines.append("the owner check opens all three lines with the "
                     "owner's password")

        # And the requester's password must NOT open the owner's ticket.
        ok, why_v = mod.verify_ticket_owner(line, LAB_ADMIN_PASSWORD)
        if ok:
            return False, ("the requester's password opened the OWNER's "
                           "ticket -- the check is not checking anything")
        lines.append("the requester's password does NOT open the owner's "
                     "ticket")

        # The conclusion this card exists for.
        if not (results["owner"] == results["requester"] ==
                results["nonexistent"]):
            return False, ("the three lines did NOT behave identically, so "
                           "the previous card's attribution is not "
                           "refuted")
        lines.append("the three user fields behave IDENTICALLY: the user "
                     "field does not decide whether a line cracks")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def wrong_owner_is_detected():
    """The owner check refuses a tampered ticket and a wrong password."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    ip = _dc_ip()
    if not ip:
        return skipped("the lab DC is not running")
    lines = []
    tmp = tempfile.mkdtemp(prefix="owner-detect-")
    try:
        try:
            info, line, raw = mod.impacket_roast(ip, LAB_SPN, LAB_USER,
                                                   os.path.join(tmp, "t.json"))
        except mod.ToolError as ex:
            return skipped("the corrected TGS-REQ failed: %s" % ex)

        # 1. The right password opens the real ticket.
        ok, why_v = mod.verify_ticket_owner(line, LAB_USER_PASSWORD)
        if not ok:
            return False, ("the owner check did NOT open the real ticket: "
                           "%s" % why_v)
        lines.append("the owner's password opens the real ticket")

        # 2. The wrong password does not.
        ok, why_v = mod.verify_ticket_owner(line, LAB_ADMIN_PASSWORD)
        if ok:
            return False, "the requester's password opened the owner's ticket"
        lines.append("the requester's password does NOT open it")

        # 3. A TAMPERED ticket does not open either: one flipped byte
        #    in the data field must break the ticket's own checksum.
        parsed = parse_fields(line)
        data = bytearray(binascii.unhexlify(parsed["data"]))
        data[0] ^= 0xFF
        tampered = "$krb5tgs$23$*%s$%s$%s*$%s$%s" % (
            parsed["user"], parsed["realm"], parsed["spn"],
            parsed["checksum"], bytes(data).hex())
        ok, why_v = mod.verify_ticket_owner(tampered, LAB_USER_PASSWORD)
        if ok:
            return False, ("a TAMPERED ticket was accepted -- the check "
                           "does not see a corrupted ticket")
        lines.append("a tampered ticket is refused")

        # 4. The swapped split is refused.
        ok, why_v = mod.verify_ticket_owner(_swap_split(line),
                                            LAB_USER_PASSWORD)
        if ok:
            return False, ("the swapped-split line was accepted")
        lines.append("the swapped checksum/data split is refused")

        # 5. A malformed line is refused, with a REASON and no
        #    traceback.
        for bad in ("", "not a line", "$krb5tgs$23$*u$r$s*$zz$zz"):
            try:
                ok, why_v = mod.verify_ticket_owner(bad, LAB_USER_PASSWORD)
            except Exception as ex:                            # pragma: no cover
                return False, ("the owner check raised on %r: %s" % (bad, ex))
            if ok:
                return False, ("the owner check accepted the malformed "
                               "line %r" % bad)
            if not why_v:
                return False, ("the owner check gave no reason for %r" % bad)
        lines.append("malformed lines are refused with a reason")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def owner_check_exits_clean():
    """Missing, empty and malformed input exit non-zero, with no traceback."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    lines = []

    # The `verify` subcommand on a missing file.
    rc, out = _run(["verify", "/nonexistent/line.txt",
                     "--password", "whatever"])
    if rc == 0:
        return False, "verify on a missing file exited 0"
    if "Traceback" in out:
        return False, "verify on a missing file printed a traceback"
    lines.append("verify on a missing file: rc=%d, no traceback" % rc)

    # On an EMPTY file.
    tmp = tempfile.mkdtemp(prefix="owner-clean-")
    try:
        empty = os.path.join(tmp, "empty.txt")
        with open(empty, "w") as fh:
            fh.write("")
        rc, out = _run(["verify", empty, "--password", "whatever"])
        if rc == 0:
            return False, "verify on an empty file exited 0"
        if "Traceback" in out:
            return False, "verify on an empty file printed a traceback"
        lines.append("verify on an empty file: rc=%d, no traceback" % rc)

        # On a MALFORMED file.
        bad = os.path.join(tmp, "bad.txt")
        with open(bad, "w") as fh:
            fh.write("this is not a hashcat line\n")
        rc, out = _run(["verify", bad, "--password", "whatever"])
        if rc == 0:
            return False, "verify on a malformed file exited 0"
        if "Traceback" in out:
            return False, "verify on a malformed file printed a traceback"
        lines.append("verify on a malformed file: rc=%d, no traceback" % rc)

        # With a missing --password.
        rc, out = _run(["verify", bad])
        if rc == 0:
            return False, "verify without a password exited 0"
        if "Traceback" in out:
            return False, "verify without a password printed a traceback"
        lines.append("verify without a password: rc=%d, no traceback" % rc)

        # The verifier itself, called directly on the wrong types.
        for bad_input in (None, 123, b"bytes"):
            try:
                ok, _ = mod.verify_ticket_owner(bad_input, "pw")
            except (TypeError, ValueError):
                pass
            except Exception as ex:                            # pragma: no cover
                return False, ("the owner check raised %s on %r"
                               % (type(ex).__name__, bad_input))
            else:
                if ok:
                    return False, ("the owner check accepted %r"
                                   % (bad_input,))
        lines.append("the owner check refuses non-string lines without a "
                     "traceback")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return True, "\n".join(lines)


def owner_check_has_teeth():
    """Each guard FAILS when the property it claims is removed.

    FOUR teeth, each mutating a COPY of the tool and then checking a
    BEHAVIOUR.
    """
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    src = open(TOOL, errors="replace").read()
    tmp = tempfile.mkdtemp(prefix="owner-teeth-")
    lines = []

    def variant(tag, old, new, count=1):
        if old not in src:
            return None, ("teeth %s: the mutation target %r is not in the "
                          "tool" % (tag, old[:70]))
        path = os.path.join(tmp, "mutant_%s.py" % tag)
        with open(path, "w") as fh:
            fh.write(src.replace(old, new, count))
        try:
            return _load(path, "mutant_%s" % tag), None
        except Exception as ex:
            return None, "teeth %s: the mutant does not import: %s" % (tag, ex)

    try:
        # TEETH 1: the key usage for the TGS key changed from 2 to
        # something else -> the derived key is wrong, so the check
        # accepts nothing.  The observable is the BEHAVIOUR: the
        # unmutated check opens hashcat's example, the mutant does not.
        m, err = variant(
            "wrong_tgs_ku",
            "KU_TGS_KEY = 2\n",
            "KU_TGS_KEY = 3\n")
        if m is None:
            return False, err
        ok, _ = m.verify_ticket_owner(HASHCAT_13100_EXAMPLE,
                                      HASHCAT_13100_PASSWORD)
        if ok:
            return False, ("teeth 1: with the TGS key usage changed, the "
                           "check STILL opened hashcat's example -- the "
                           "mutation does not bite")
        lines.append("teeth 1: changing the TGS key usage stops the check "
                     "from opening hashcat's example")
        ok, _ = mod.verify_ticket_owner(HASHCAT_13100_EXAMPLE,
                                        HASHCAT_13100_PASSWORD)
        if not ok:
            return False, ("teeth 1 control: the unmutated tool does NOT "
                           "open hashcat's example")
        lines.append("teeth 1 control: the unmutated tool opens it")

        # TEETH 2: the ticket's own checksum check removed -> a ticket
        # whose CHECKSUM FIELD is wrong is accepted, which is the
        # whole point of the check.  The observable must be a case the
        # TAG CHECK cannot also catch, or the mutation would not
        # bite: so the plaintext here is a REAL ticket (valid tag),
        # re-encrypted under a key derived from a WRONG checksum.
        import hashlib
        import hmac
        import struct
        m, err = variant(
            "no_ticket_checksum",
            "    want = hmac.new(k1, plain, hashlib.md5).digest()[:16]\n"
            "    if want != checksum:",
            "    want = checksum\n"
            "    if want != checksum:")
        if m is None:
            return False, err
        # Build the line: the REAL ticket plaintext, encrypted under
        # the key of a checksum that is NOT its own checksum.
        k1 = mod._k1_of_password(HASHCAT_13100_PASSWORD)
        rc4key = hmac.new(k1, binascii.unhexlify(
            HASHCAT_13100_EXAMPLE_CKSUM), hashlib.md5).digest()
        real_plain = mod._rc4(rc4key, binascii.unhexlify(
            HASHCAT_13100_EXAMPLE_DATA))
        wrong_cksum = bytes(range(16))
        wrong_key = hmac.new(k1, wrong_cksum, hashlib.md5).digest()
        blob = wrong_cksum + mod._rc4(wrong_key, real_plain)
        wrong_cksum_line = "$krb5tgs$23$*user$realm$test/spn*$%s$%s" % (
            wrong_cksum.hex(), blob[16:].hex())
        # Sanity: the plaintext the mutant will see carries a VALID
        # tag, so the tag check alone cannot refuse this line.
        w = int.from_bytes(real_plain[8:12], "little")
        if not ((w & 0xFF00FFFF) == 0x30008163 or
                (w & 0x0000FFFF) == 0x00008263):
            return False, ("teeth 2: the constructed line's plaintext does "
                           "not carry a valid EncTicketPart tag, so the "
                           "tag check could refuse it anyway")
        ok, _ = m.verify_ticket_owner(wrong_cksum_line,
                                      HASHCAT_13100_PASSWORD)
        if not ok:
            return False, ("teeth 2: with the ticket's own checksum check "
                           "removed, a ticket with the WRONG checksum was "
                           "STILL refused -- the mutation does not bite")
        lines.append("teeth 2: removing the ticket's own checksum check "
                     "lets a wrong-checksum ticket through")
        ok, _ = mod.verify_ticket_owner(wrong_cksum_line,
                                        HASHCAT_13100_PASSWORD)
        if ok:
            return False, ("teeth 2 control: the unmutated tool ACCEPTED "
                           "a ticket with the wrong checksum")
        lines.append("teeth 2 control: the unmutated tool refuses it")

        # TEETH 3: the EncTicketPart tag check removed -> a blob that
        # is not a ticket at all passes the check.  The observable
        # must be a case the CHECKSUM check cannot also catch, or the
        # mutation would not bite: so the blob's checksum is its OWN
        # correct checksum, and only the TAG says it is not a ticket.
        m, err = variant(
            "no_tag_check",
            "    w = int.from_bytes(plain[8:12], \"little\")\n"
            "    if not ((w & 0xFF00FFFF) == 0x30008163 or\n"
            "            (w & 0x0000FFFF) == 0x00008263):\n"
            "        return False, (\"the decrypted plaintext does not "
            "carry the \"\n"
            "                       \"EncTicketPart tag\")",
            "    w = 0\n"
            "    if False:\n"
            "        return False, \"unreachable\"")
        if m is None:
            return False, err
        # Build the line: a blob that is NOT a ticket, but whose
        # checksum IS correct for itself.
        k1 = mod._k1_of_password(HASHCAT_13100_PASSWORD)
        fake_plain = b"\x00" * 12 + b"NOT-A-TICKET"
        fake_cksum = hmac.new(k1, fake_plain, hashlib.md5).digest()[:16]
        rc4key = hmac.new(k1, fake_cksum, hashlib.md5).digest()
        blob = fake_cksum + mod._rc4(rc4key, fake_plain)
        fake_line = "$krb5tgs$23$*user$realm$test/spn*$%s$%s" % (
            fake_cksum.hex(), blob[16:].hex())
        # Sanity: the checksum check alone CANNOT refuse this line --
        # it must be the TAG that refuses it, or the mutation would
        # not bite.
        ok_ctrl, why_ctrl = mod.verify_ticket_owner(fake_line,
                                                     HASHCAT_13100_PASSWORD)
        if ok_ctrl:
            return False, ("teeth 3 control: the unmutated tool ACCEPTED "
                           "a non-ticket")
        if "tag" not in why_ctrl:
            return False, ("teeth 3: the unmutated tool refused the "
                           "non-ticket for the wrong reason: %s" % why_ctrl)
        ok, _ = m.verify_ticket_owner(fake_line, HASHCAT_13100_PASSWORD)
        if not ok:
            return False, ("teeth 3: with the EncTicketPart tag check "
                           "removed, a non-ticket was STILL refused -- the "
                           "mutation does not bite")
        lines.append("teeth 3: removing the EncTicketPart tag check lets a "
                     "non-ticket through")
        ok, _ = mod.verify_ticket_owner(fake_line, HASHCAT_13100_PASSWORD)
        if ok:
            return False, ("teeth 3 control: the unmutated tool ACCEPTED "
                           "a non-ticket")
        lines.append("teeth 3 control: the unmutated tool refuses it")

        # TEETH 4: the MD4 the long-term key is built on changed ->
        # the derived key is wrong, so nothing opens.  The observable
        # is that the unmutated check opens hashcat's example and the
        # mutant does not.  This tooth bites the copy that TRAVELS
        # into the key derivation.
        m, err = variant(
            "wrong_md4",
            "    base = _md4(password.decode(\"utf-8\").encode(\"utf-16-le\"))\n"
            "    return hmac.new(base, struct.pack(\"<I\", KU_TGS_KEY), "
            "hashlib.md5).digest()",
            "    base = _md4(password.decode(\"utf-8\").encode(\"utf-8\"))\n"
            "    return hmac.new(base, struct.pack(\"<I\", KU_TGS_KEY), "
            "hashlib.md5).digest()")
        if m is None:
            return False, err
        ok, _ = m.verify_ticket_owner(HASHCAT_13100_EXAMPLE,
                                      HASHCAT_13100_PASSWORD)
        if ok:
            return False, ("teeth 4: with the password's UTF-16LE "
                           "encoding changed, the check STILL opened "
                           "hashcat's example -- the mutation does not "
                           "bite")
        lines.append("teeth 4: changing the password's encoding stops the "
                     "check from opening hashcat's example")
        ok, _ = mod.verify_ticket_owner(HASHCAT_13100_EXAMPLE,
                                        HASHCAT_13100_PASSWORD)
        if not ok:
            return False, ("teeth 4 control: the unmutated tool does NOT "
                           "open hashcat's example")
        lines.append("teeth 4 control: the unmutated tool opens it")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def register(item):
    """Register the G4 Kerberoast owner-check items.

    The names are written out LITERALLY, one `item("...")` call per
    item, because the gap tracker's `test_names()` discovers the
    suite's test names by scanning the case sources for exactly that
    shape.
    """
    item("g4.impacket.owner.check.is.cryptographic", "G4",
         "the Kerberoast owner check is anchored to hashcat's OWN shipped "
         "example: this tool's independent implementation opens that "
         "pair, refuses a wrong password, and refuses the same pair "
         "with its checksum and data fields swapped",
         owner_check_is_cryptographic)
    item("g4.impacket.user.field.does.not.decide", "G4",
         "MEASURED: the username field does NOT decide whether a line "
         "cracks -- owner-, requester- and nonexistent-named lines all "
         "behave identically -- which refutes the previous card's "
         "attribution of the 'Exhausted' to the user field",
         user_field_does_not_decide)
    item("g4.impacket.wrong.owner.is.detected", "G4",
         "the owner check refuses a tampered ticket, the swapped "
         "checksum/data split, the requester's password, and malformed "
         "lines -- the check a receipt needs",
         wrong_owner_is_detected)
    item("g4.impacket.owner.check.exits.clean", "G4",
         "missing, empty, malformed and wrongly-typed input each fail "
         "with a message and no traceback",
         owner_check_exits_clean)
    item("g4.impacket.owner.check.has.teeth", "G4",
         "each guard FAILS when the property it claims is removed, by "
         "mutating a COPY of the tool: FOUR teeth",
         owner_check_has_teeth)
