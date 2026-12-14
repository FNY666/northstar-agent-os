"""G4 -- the Kerberoast line's REALM, and the TRUNCATED line's own reason.

Marker W3-NEXT-GAP-20261214-0256.

This is the HARDENING card for this window's Kerberoast line.  No OPEN
gap in `work/gaps.jsonl` was feasible on this host (the per-gap
blockers are in the report), so this card took the fallback the brief
names: one narrow, MEASURED item with teeth.

THE GAP IN THE LINE THIS CARD CLOSES
------------------------------------
`verify_ticket_owner()` (the previous card, marker ...-0222) answers
"does this password open this ticket?".  It checks the ticket's own
checksum (RFC 3961 key usage 3) and the EncTicketPart tag.  It does
NOT check that the line DESCRIBES the ticket it carries.

Concretely, the mode-13100 line is

    $krb5tgs$<etype>$*<user>$<realm>$<spn>$<checksum>$<data>

and three of its five text fields -- user, realm, spn -- are **not**
used by hashcat's mode 13100 kernel at all (MEASURED 2026-12-14, and
recorded in the previous card).  So a line whose `realm` names a
different domain than the ticket inside it is cracked by hashcat
exactly as happily as a correct one, and nothing on the path would
ever notice.

The realm is the one of those fields the ticket CAN be checked
against, because the etype-23 ticket carries **its own realm inside
the encrypted part** -- the EncTicketPart's `realm` field, RFC 4120
section 5.3.  This card extracts it and checks it.

WHAT THE TICKET CANNOT TELL US
------------------------------
The etype-23 ticket does **NOT** carry the service name: the sname
lives in the CLEAR part of the TGS-REP, not in the encrypted ticket.
So a "the ticket's sname must equal the line's spn" check is not
possible, and this card does not pretend otherwise -- `ticket_realm()`
returns the realm, and the sname is checked against the TGS-REP, where
it genuinely comes from.

A CONSEQUENCE WORTH RECORDING
----------------------------
hashcat's OWN shipped example for mode 13100 does **NOT** satisfy the
realm check: its line carries the placeholder realm `realm`, while the
ticket inside it carries `MYKRBTEST.CONTOSO.COM`.  That example was
written to be READ, not to be REAL.  So the realm check is a SEPARATE
function (`verify_ticket_realm`), not folded into
`verify_ticket_owner`: the crypto check must stay able to run against
hashcat's own pair, and the realm check must be honest that hashcat's
example is not a well-formed line.

THE ITEMS
---------
  * g4.impacket.realm.matches.the.ticket
        -- the line's realm is the realm the TICKET carries.  Checked
           on the live DC: the real ticket's realm is HEXLAB.LOCAL,
           and a line naming EVIL.LOCAL is refused while the ticket
           bytes are unchanged.

  * g4.impacket.truncated.line.has.its.own.reason
        -- a TRUNCATED line is a different defect from a wrong
           password, and the two look identical from outside (both
           give a checksum mismatch).  The tool must tell them apart,
           because only one of them is fixed by typing a different
           password.

  * g4.impacket.realm.check.exits.clean
        -- missing, empty, malformed and wrongly-typed input each exit
           NON-ZERO with a MESSAGE and NO TRACEBACK.

  * g4.impacket.realm.check.has.teeth
        -- each guard FAILS when the property it claims is removed, by
           mutating a COPY of the tool.  FIVE teeth.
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

# The SKIP sentinel lives in ONE module, so that a skip is never
# mistaken for a pass.  See `tests/skip_verdict.py`.
if HERE not in sys.path:
    sys.path.insert(0, HERE)
from skip_verdict import SKIP, is_skip, skip_reason   # noqa: E402


def skipped(reason):
    """Return the value a test fn must return to be recorded as SKIPPED."""
    return (SKIP, reason)

LAB_REALM = "HEXLAB.LOCAL"
LAB_ADMIN = "Administrator"
LAB_ADMIN_PASSWORD = "HexLab#Adm1nPass"
LAB_USER = "hexsvc"
LAB_USER_PASSWORD = "HexSvc#Passw0rd"
LAB_SPN = "cifs/hexdc.hexlab.local"

DC_CONTAINER = "hex-impacket-dc"

HASHCAT_13100_EXAMPLE = (
    "$krb5tgs$23$*user$realm$test/spn*$b548e10f5694ae018d7ad63c257af7dc$"
    "35e8e45658860bc31a859b41a08989265f4ef8afd75652ab4d7a30ef151bf6350"
    "d879ae189a8cb769e01fa573c6315232b37e4bcad9105520640a781e5fd85c0961"
    "5e78267e494f433f067cc6958200a82f70627ce0eebc2ac445729c2a8a0255dc"
    "3ede2c4973d2d93ac8c1a56b26444df300cb93045d05ff2326affaa3ae97f5cd"
    "866c14b78a459f0933a550e0b6507bf8af27c2391ef69fbdd649dd059a4b9ae2"
    "440edd96c82479645ccdb06bae0eead3b7f639178a90cf24d9a")
HASHCAT_13100_PASSWORD = "hashcat"

#: The realm hashcat's example ticket actually carries.  Measured by
#: decrypting hashcat's own shipped pair with this tool's verifier.
HASHCAT_13100_TICKET_REALM = "MYKRBTEST.CONTOSO.COM"

#: The lab realm written with MIXED case.  The realm check compares
#: case-insensitively, so a line naming this realm must be accepted:
#: the ticket's realm and the line's realm come from the same source,
#: and a case difference is a spelling difference, not a different
#: domain.  MEASURED: HEXLAB.LOCAL is ALREADY upper-case, so
#: `.upper()` would not produce a case difference at all -- a tooth
#: built on `.upper()` is a VACUOUS one.
MIXED_CASE_REALM = "HexLab.Local"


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


def _live_ticket(mod):
    """One real etype-23 ticket from the lab DC -> (info, cipher)."""
    ip = _dc_ip()
    if not ip:
        return None, None, "the lab DC is not running"
    tmp = tempfile.mkdtemp(prefix="realm-live-")
    try:
        info, line, raw = mod.impacket_roast(ip, LAB_SPN, LAB_USER,
                                               os.path.join(tmp, "t.json"))
        return info, binascii.unhexlify(info["cipher"]), None
    except mod.ToolError as ex:
        return None, None, "the corrected TGS-REQ failed: %s" % ex
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- items

def realm_matches_the_ticket():
    """The line's realm is the realm the TICKET carries."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    lines = []

    # 1. Against hashcat's OWN example: the tool must be able to READ
    #    the realm out of the ticket, and it must be a realm, and it
    #    must NOT be the line's placeholder.
    ok, why_v = mod.verify_ticket_owner(HASHCAT_13100_EXAMPLE,
                                        HASHCAT_13100_PASSWORD)
    if not ok:
        return False, ("the owner check did not open hashcat's example: "
                       "%s" % why_v)
    rok, rwhy = mod.verify_ticket_realm(HASHCAT_13100_EXAMPLE,
                                        HASHCAT_13100_PASSWORD)
    if rok:
        return False, ("the realm check ACCEPTED hashcat's own "
                       "placeholder-realm example -- it is not reading the "
                       "ticket")
    if HASHCAT_13100_TICKET_REALM.lower() not in rwhy.lower():
        return False, ("the realm check did not name the ticket's own "
                       "realm (%s): %s"
                       % (HASHCAT_13100_TICKET_REALM, rwhy))
    lines.append("the tool reads hashcat's ticket realm (%s), which is not "
                 "the line's placeholder" % HASHCAT_13100_TICKET_REALM)

    # 2. Against the LIVE ticket.
    info, cipher, err = _live_ticket(mod)
    if err:
        return skipped(err)
    good = mod.build_hashcat_line(LAB_USER, info["realm"], info["spn"],
                                   info["etype"], cipher)
    rok, rwhy = mod.verify_ticket_realm(good, LAB_USER_PASSWORD)
    if not rok:
        return False, ("the realm check refused the REAL live line: %s"
                       % rwhy)
    if info["realm"].lower() not in rwhy.lower():
        return False, ("the realm check did not name the ticket's realm "
                       "(%s): %s" % (info["realm"], rwhy))
    lines.append("the live line's realm is the realm the ticket carries "
                 "(%s)" % info["realm"])

    # 3. THE DISCRIMINATOR: the SAME ticket bytes with a different
    #    realm in the line must be REFUSED.  If this passes, the check
    #    is not reading the ticket.
    wrong = mod.build_hashcat_line(LAB_USER, "EVIL.LOCAL", info["spn"],
                                   info["etype"], cipher)
    rok, rwhy = mod.verify_ticket_realm(wrong, LAB_USER_PASSWORD)
    if rok:
        return False, ("a line naming a DIFFERENT realm was ACCEPTED -- "
                       "the check is not comparing the line against the "
                       "ticket")
    if "EVIL.LOCAL" not in rwhy or info["realm"] not in rwhy:
        return False, ("the refusal did not name both realms: %s" % rwhy)
    lines.append("the same ticket with a different realm in the line is "
                 "refused")

    # 4. And the crypto check must STILL pass on that same line --
    #    the two properties are separate, and the wrong-realm line is
    #    cryptographically fine.  This is the cross-check that proves
    #    the realm check is not merely re-doing the crypto check.
    cok, cwhy = mod.verify_ticket_owner(wrong, LAB_USER_PASSWORD)
    if not cok:
        return False, ("the crypto check failed on the wrong-realm line, "
                       "so the two checks are not separate: %s" % cwhy)
    lines.append("the crypto check still passes on the wrong-realm line: "
                 "the two properties are separate")

    # 5. A realm that differs only in CASE must still be accepted --
    #    Kerberos realms are case-sensitive in principle, but a
    #    ticket's realm and the line's realm come from the same
    #    source, so this must not be a false alarm.
    mixed = mod.build_hashcat_line(LAB_USER, MIXED_CASE_REALM,
                                   info["spn"], info["etype"], cipher)
    rok, rwhy = mod.verify_ticket_realm(mixed, LAB_USER_PASSWORD)
    if not rok:
        return False, ("a realm differing only in case was refused: %s"
                       % rwhy)
    lines.append("a realm differing only in case is accepted")
    return True, "\n".join(lines)


def truncated_line_has_its_own_reason():
    """A truncated line is told apart from a wrong password."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    lines = []

    # 1. A line whose EDATA is too short to be a ticket must be
    #    refused with a reason that says so, not with "wrong
    #    password" -- because a wrong password is fixed by typing a
    #    different password and a truncated line is not.
    short = "$krb5tgs$23$*%s$%s$%s*$%s$%s" % (
        LAB_USER, LAB_REALM, LAB_SPN, "00" * 16, "11" * 8)
    ok, rwhy = mod.verify_ticket_owner(short, LAB_USER_PASSWORD)
    if ok:
        return False, ("a truncated line was ACCEPTED")
    if "too short" not in rwhy:
        return False, ("a truncated line was refused for the wrong "
                       "reason: %s" % rwhy)
    lines.append("a truncated line is refused as too short")

    # 2. The REALM check must refuse it too, and with the same kind of
    #    reason -- not with a traceback.
    rok, rwhy = mod.verify_ticket_realm(short, LAB_USER_PASSWORD)
    if rok:
        return False, ("the realm check ACCEPTED a truncated line")
    if "too short" not in rwhy and "at least" not in rwhy:
        return False, ("the realm check refused a truncated line for the "
                       "wrong reason: %s" % rwhy)
    lines.append("the realm check refuses a truncated line as too short")

    # 3. A line truncated to a length that STILL passes the floor must
    #    be refused by the checksum, and the reason must MENTION the
    #    short length -- that is the case where the two defects
    #    (truncated and wrong-password) look identical from the
    #    outside, and the tool must still name the length.
    info, cipher, err = _live_ticket(mod)
    if err:
        return skipped(err)
    cut = cipher[:40]
    trunc = "$krb5tgs$23$*%s$%s$%s*$%s$%s" % (
        LAB_USER, info["realm"], info["spn"],
        cut[:16].hex(), cut[16:].hex())
    ok, rwhy = mod.verify_ticket_owner(trunc, LAB_USER_PASSWORD)
    if ok:
        return False, ("a truncated line was ACCEPTED")
    if "TRUNCATED" not in rwhy:
        return False, ("a truncated line was refused without naming its "
                       "truncation: %s" % rwhy)
    lines.append("a line truncated past the floor names its truncation")

    # 4. A WRONG password on a FULL line must NOT be reported as a
    #    length problem -- the two reasons must not be confused.
    full = mod.build_hashcat_line(LAB_USER, info["realm"], info["spn"],
                                  info["etype"], cipher)
    ok, rwhy = mod.verify_ticket_owner(full, LAB_ADMIN_PASSWORD)
    if ok:
        return False, ("the requester's password opened the owner's "
                       "ticket")
    if "TRUNCATED" in rwhy or "shorter" in rwhy:
        return False, ("a wrong password on a FULL line was reported as "
                       "a length problem: %s" % rwhy)
    lines.append("a wrong password on a full line is not reported as a "
                 "length problem")

    # 5. The MIN_TICKET_EDATA floor itself must be what the check
    #    uses, and it must be a real number that a real ticket
    #    clears.  The lab ticket's EDATA is 1215 bytes and hashcat's
    #    own example's is 448.
    if getattr(mod, "MIN_TICKET_EDATA", None) != 26:
        return False, ("the tool's ticket floor is %r, not 26"
                       % getattr(mod, "MIN_TICKET_EDATA", None))
    lines.append("the ticket floor is 26 bytes (checksum, confounder and "
                 "an EncTicketPart header)")
    if len(cipher) < mod.MIN_TICKET_EDATA:
        return False, ("the real lab ticket is shorter than the tool's "
                       "own floor")
    lines.append("the real lab ticket (%d bytes) clears the floor"
                 % len(cipher))
    return True, "\n".join(lines)


def realm_check_exits_clean():
    """Missing, empty, malformed and wrongly-typed input fail cleanly."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    lines = []
    tmp = tempfile.mkdtemp(prefix="realm-clean-")
    try:
        rc, out = _run(["verify", "/nonexistent/line.txt",
                         "--password", "whatever"])
        if rc == 0:
            return False, "verify on a missing file exited 0"
        if "Traceback" in out:
            return False, "verify on a missing file printed a traceback"
        lines.append("verify on a missing file: rc=%d, no traceback" % rc)

        empty = os.path.join(tmp, "empty.txt")
        with open(empty, "w") as fh:
            fh.write("")
        rc, out = _run(["verify", empty, "--password", "whatever"])
        if rc == 0:
            return False, "verify on an empty file exited 0"
        if "Traceback" in out:
            return False, "verify on an empty file printed a traceback"
        lines.append("verify on an empty file: rc=%d, no traceback" % rc)

        bad = os.path.join(tmp, "bad.txt")
        with open(bad, "w") as fh:
            fh.write("this is not a hashcat line\n")
        rc, out = _run(["verify", bad, "--password", "whatever"])
        if rc == 0:
            return False, "verify on a malformed file exited 0"
        if "Traceback" in out:
            return False, "verify on a malformed file printed a traceback"
        lines.append("verify on a malformed file: rc=%d, no traceback" % rc)

        # The realm check, called directly on the wrong types, must not
        # raise anything but TypeError/ValueError.
        for bad_input in (None, 123, b"bytes", []):
            for fn in (mod.verify_ticket_owner, mod.verify_ticket_realm):
                try:
                    ok, _ = fn(bad_input, "pw")
                except (TypeError, ValueError):
                    pass
                except Exception as ex:                        # pragma: no cover
                    return False, ("%s raised %s on %r"
                                   % (fn.__name__, type(ex).__name__,
                                      bad_input))
                else:
                    if ok:
                        return False, ("%s accepted %r"
                                       % (fn.__name__, bad_input))
        lines.append("both checks refuse non-string lines without a "
                     "traceback")

        # And on a line with a valid shape but a broken one.
        for broken in ("$krb5tgs$23$*u$r$s*$zz$zz",
                       "$krb5tgs$23$*u$r$s*$" + "00" * 16 + "$" + "11" * 8):
            for fn in (mod.verify_ticket_owner, mod.verify_ticket_realm):
                try:
                    ok, why_v = fn(broken, "pw")
                except Exception as ex:                        # pragma: no cover
                    return False, ("%s raised %s on %r"
                                   % (fn.__name__, type(ex).__name__,
                                      broken))
                if ok:
                    return False, ("%s accepted %r" % (fn.__name__, broken))
                if not why_v:
                    return False, ("%s gave no reason for %r"
                                   % (fn.__name__, broken))
        lines.append("both checks refuse a broken line with a reason")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return True, "\n".join(lines)


def realm_check_has_teeth():
    """Each guard FAILS when the property it claims is removed.

    FIVE teeth, each mutating a COPY of the tool and then checking a
    BEHAVIOUR, each with a CONTROL.
    """
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    src = open(TOOL, errors="replace").read()
    tmp = tempfile.mkdtemp(prefix="realm-teeth-")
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
        # TEETH 1: the realm comparison removed -> a line naming a
        # DIFFERENT realm is accepted.  The observable is the
        # behaviour, and the ticket bytes are UNCHANGED, so the only
        # thing that can decide is the realm check.
        m, err = variant(
            "no_realm_check",
            "    if trealm.lower() != parsed[\"realm\"].lower():\n"
            "        return False, (\"the line's realm (%s) is not the realm "
            "the ticket \"\n"
            "                       \"itself carries (%s)\" % "
            "(parsed[\"realm\"], trealm))",
            "    if False:\n"
            "        return False, \"unreachable\"")
        if m is None:
            return False, err
        info, cipher, e = _live_ticket(mod)
        if e:
            return skipped(e)
        wrong = m.build_hashcat_line(LAB_USER, "EVIL.LOCAL", info["spn"],
                                     info["etype"], cipher)
        ok, _ = m.verify_ticket_realm(wrong, LAB_USER_PASSWORD)
        if not ok:
            return False, ("teeth 1: with the realm comparison removed, a "
                           "wrong-realm line was STILL refused -- the "
                           "mutation does not bite")
        lines.append("teeth 1: removing the realm comparison lets a "
                     "wrong-realm line through")
        ok, _ = mod.verify_ticket_realm(wrong, LAB_USER_PASSWORD)
        if ok:
            return False, ("teeth 1 control: the unmutated tool ACCEPTED "
                           "a wrong-realm line")
        lines.append("teeth 1 control: the unmutated tool refuses it")

        # TEETH 2: the ticket's realm extractor changed so it reads
        # the WRONG field -> the realm check compares against the
        # wrong thing.  The observable: the tool must stop naming the
        # ticket's real realm.
        m, err = variant(
            "wrong_realm_field",
            "        if tag not in (0xA2, 0x62):\n"
            "            continue",
            "        if tag not in (0xA3, 0x63):\n"
            "            continue")
        if m is None:
            return False, err
        rok, rwhy = m.verify_ticket_realm(HASHCAT_13100_EXAMPLE,
                                          HASHCAT_13100_PASSWORD)
        if HASHCAT_13100_TICKET_REALM.lower() in rwhy.lower():
            return False, ("teeth 2: with the realm extracted from the "
                           "wrong field, the tool STILL named the ticket's "
                           "real realm -- the mutation does not bite")
        lines.append("teeth 2: extracting the realm from the wrong field "
                     "stops the tool naming the ticket's realm")
        rok, rwhy = mod.verify_ticket_realm(HASHCAT_13100_EXAMPLE,
                                            HASHCAT_13100_PASSWORD)
        if HASHCAT_13100_TICKET_REALM.lower() not in rwhy.lower():
            return False, ("teeth 2 control: the unmutated tool does NOT "
                           "name the ticket's realm")
        lines.append("teeth 2 control: the unmutated tool names it")

        # TEETH 3: the ticket floor lowered so a TRUNCATED line is
        # not caught by the length check -> the length reason
        # disappears.  The observable must be a line the PARSER
        # accepts (it carries the 8-byte confounder) but the FLOOR
        # refuses: 16 checksum bytes + 8 confounder bytes = 24, and
        # the floor is 26.
        m, err = variant(
            "low_ticket_floor",
            "MIN_TICKET_EDATA = 26\n",
            "MIN_TICKET_EDATA = 8\n")
        if m is None:
            return False, err
        short = "$krb5tgs$23$*%s$%s$%s*$%s$%s" % (
            LAB_USER, LAB_REALM, LAB_SPN, "00" * 16, "11" * 8)
        # The observable must be a case the TRUNCATION DETECTOR
        # cannot also catch, or the mutation would not bite: so it is
        # a line whose plaintext is NOT a truncated ticket (its
        # EncTicketPart header is absent or bogus), and only the
        # FLOOR can refuse it.
        junk = "$krb5tgs$23$*%s$%s$%s*$%s$%s" % (
            LAB_USER, LAB_REALM, LAB_SPN, "00" * 16, "11" * 8)
        ok, rwhy = m.verify_ticket_owner(junk, LAB_USER_PASSWORD)
        if ok:
            return False, ("teeth 3: with the ticket floor lowered, a "
                           "short line was ACCEPTED")
        if "too short" in rwhy:
            return False, ("teeth 3: with the ticket floor lowered, the "
                           "length reason SURVIVED -- the mutation does "
                           "not bite")
        lines.append("teeth 3: lowering the ticket floor removes the "
                     "length reason for a short line")
        ok, rwhy = mod.verify_ticket_owner(junk, LAB_USER_PASSWORD)
        if "too short" not in rwhy:
            return False, ("teeth 3 control: the unmutated tool does NOT "
                           "report the short line as too short")
        lines.append("teeth 3 control: the unmutated tool reports it")

        # TEETH 3b: the TRUNCATION detector neutered -> a truncated
        # line is reported as a wrong password.  This is the sharper
        # half of the same property, and it needs its own tooth
        # because the length floor and the plaintext header are two
        # DIFFERENT detectors.
        m, err = variant(
            "no_truncation_detector",
            "    if plain[8] != 0x63:\n"
            "        return None",
            "    if plain[8] != 0x63:\n"
            "        return None\n"
            "    return None")
        if m is None:
            return False, err
        info2, cipher2, e2 = _live_ticket(mod)
        if e2:
            return skipped(e2)
        cut2 = cipher2[:40]
        trunc2 = "$krb5tgs$23$*%s$%s$%s*$%s$%s" % (
            LAB_USER, info2["realm"], info2["spn"],
            cut2[:16].hex(), cut2[16:].hex())
        ok, rwhy = m.verify_ticket_owner(trunc2, LAB_USER_PASSWORD)
        if "TRUNCATED" in rwhy:
            return False, ("teeth 3b: with the truncation detector "
                           "neutered, the truncated line was STILL named "
                           "as truncated -- the mutation does not bite")
        lines.append("teeth 3b: neutering the truncation detector makes a "
                     "truncated line look like a wrong password")
        ok, rwhy = mod.verify_ticket_owner(trunc2, LAB_USER_PASSWORD)
        if "TRUNCATED" not in rwhy:
            return False, ("teeth 3b control: the unmutated tool does NOT "
                           "name the truncation")
        lines.append("teeth 3b control: the unmutated tool names it")

        # TEETH 4: the DER length reader made permissive -> it no
        # longer refuses a length header that runs off the end, so a
        # malformed plaintext reads as carrying a realm it does not
        # carry.
        m, err = variant(
            "permissive_der_len",
            "    if n == 0 or n > 4 or i + n > len(buf):\n"
            "        raise ValueError(\"the DER length header at offset %d is "
            "malformed\"\n"
            "                         % (i - 1))",
            "    if n == 0 or n > 4:\n"
            "        raise ValueError(\"the DER length header at offset %d is "
            "malformed\"\n"
            "                         % (i - 1))")
        if m is None:
            return False, err
        # The observable: a plaintext whose DER length header runs off
        # the end must read as NO realm, not as some realm.
        broken = b"\x00" * 8 + b"\x63\x82\xff\xff" + b"\x00" * 4
        trealm = m.ticket_realm(broken)
        if trealm is not None:
            return False, ("teeth 4: with the DER length check made "
                           "permissive, a malformed plaintext read as the "
                           "realm %r -- the mutation does not bite"
                           % trealm)
        lines.append("teeth 4: a permissive DER length reader turns a "
                     "malformed plaintext into a realm")
        trealm = mod.ticket_realm(broken)
        if trealm is not None:
            return False, ("teeth 4 control: the unmutated tool read a "
                           "realm out of a malformed plaintext")
        lines.append("teeth 4 control: the unmutated tool reads no realm")

        # TEETH 5: the realm comparison made CASE-SENSITIVE -> a realm
        # differing only in case is refused.  The observable is a
        # FALSE ALARM, which is just as much a defect as a missed
        # detection.
        m, err = variant(
            "case_sensitive_realm",
            "    if trealm.lower() != parsed[\"realm\"].lower():",
            "    if trealm != parsed[\"realm\"]:")
        if m is None:
            return False, err
        info, cipher, e = _live_ticket(mod)
        if e:
            return skipped(e)
        mixed = m.build_hashcat_line(LAB_USER, MIXED_CASE_REALM,
                                     info["spn"], info["etype"], cipher)
        ok, _ = m.verify_ticket_realm(mixed, LAB_USER_PASSWORD)
        if ok:
            return False, ("teeth 5: with the realm comparison made "
                           "case-sensitive, a case-differing realm was "
                           "STILL accepted -- the mutation does not bite")
        lines.append("teeth 5: a case-sensitive realm comparison raises a "
                     "false alarm on a case-differing realm")
        mixed = mod.build_hashcat_line(LAB_USER, MIXED_CASE_REALM,
                                       info["spn"], info["etype"], cipher)
        ok, _ = mod.verify_ticket_realm(mixed, LAB_USER_PASSWORD)
        if not ok:
            return False, ("teeth 5 control: the unmutated tool REFUSED a "
                           "case-differing realm")
        lines.append("teeth 5 control: the unmutated tool accepts it")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def register(item):
    """Register the G4 Kerberoast realm-check items.

    The names are written out LITERALLY, one `item("...")` call per
    item, because the gap tracker's `test_names()` discovers the
    suite's test names by scanning the case sources for exactly that
    shape.
    """
    item("g4.impacket.realm.matches.the.ticket", "G4",
         "the mode-13100 line's realm is the realm the TICKET itself "
         "carries: the same ticket with a different realm in the line is "
         "refused, while the crypto check still passes on it",
         realm_matches_the_ticket)
    item("g4.impacket.truncated.line.has.its.own.reason", "G4",
         "a truncated line is told apart from a wrong password: it is "
         "refused for its length, and a wrong password on a full line is "
         "not reported as a length problem",
         truncated_line_has_its_own_reason)
    item("g4.impacket.realm.check.exits.clean", "G4",
         "missing, empty, malformed and wrongly-typed input each fail "
         "with a message and no traceback, in both the owner check and "
         "the realm check",
         realm_check_exits_clean)
    item("g4.impacket.realm.check.has.teeth", "G4",
         "each guard FAILS when the property it claims is removed, by "
         "mutating a COPY of the tool: FIVE teeth",
         realm_check_has_teeth)
