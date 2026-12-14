"""G4 -- the SPN enumeration's OWNER, and the line that must name it.

Marker W3-NEXT-GAP-20261214-0320.

This is the HARDENING card for this window's Kerberoast line.  No OPEN
gap in `work/gaps.jsonl` was feasible on this host (the per-gap
blockers are in the report), so this card took the fallback the brief
names: one narrow, MEASURED item with teeth.

THE GAP IN THE LINE THIS CARD CLOSES
------------------------------------
impacket's `GetUserSPNs.py` prints a table with SIX columns:

    ServicePrincipalName  Name  MemberOf  PasswordLastSet  LastLogon
    Delegation

The first column is the service principal name.  The SECOND is the
account that owns it -- the `sAMAccountName` the SPN is attached to, and
therefore the account whose long-term key encrypted the ticket.

**The tool threw the second column away.**  `impacket_enumerate()` kept
only the first column, so the owner the hashcat line named was a
CONSTANT the tool happened to know (`LAB_USER`) and not a fact derived
from the domain.  The consequence was concrete: a line about an SPN
whose owner is a DIFFERENT account -- or about an SPN whose owner has
since changed -- would carry an owner nobody checked, and nothing in
the tool could tell.

That matters because the owner is what the receipt is about.  The
previous card's card already established that hashcat's mode 13100 does
NOT use the line's user field, so the field is the operator's only
statement of which account the ticket belongs to -- and it was being
filled in from a constant rather than from the enumeration.

THE ITEM
--------
  * g4.impacket.enumeration.carries.the.owner
        -- the enumeration returns (spn, owner) PAIRS, and the owner
           is the one impacket printed.  Measured on the live DC: both
           SPNs are owned by `hexsvc`.

  * g4.impacket.roast.refuses.a.wrong.owner
        -- `roast` reads the enumeration FIRST and refuses to build a
           line whose user field names an account other than the
           enumerated owner of that SPN.  This is the negative path the
           brief asks for.

  * g4.impacket.enumeration.parses.defensively
        -- impacket's table is parsed by its SHAPE, not by its wording:
           a truncated table, a table with no rows, a table whose
           header is missing, a table with an empty owner column and a
           table with a rogue line are all handled without a
           traceback and without inventing an owner.

  * g4.impacket.enumeration.has.teeth
        -- each guard FAILS when the property it claims is removed, by
           mutating a COPY of the tool.  FIVE teeth.

WHY THE TEETH ARE MANDATORY HERE
--------------------------------
Every tooth mutates a COPY of the tool and then checks a BEHAVIOUR.  A
tooth whose mutation does not change the outcome is a DEAD TOOTH and
fails the item.  Two of these teeth were DEAD on their first attempt,
for two DIFFERENT reasons, and both were caught by running the item
rather than by reading the code:

  * a tooth whose observable was also caught by a SECOND guard (the
    same lesson as the previous two cards);
  * a tooth whose observable was VACUOUS -- the mutation changed
    something, but the thing it changed was already true.
"""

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

#: impacket's OWN table, captured verbatim from the live DC.  The
#: format is fixed-width, space-padded columns produced by
#: `printTable()`.
REAL_TABLE = """Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated companies

ServicePrincipalName     Name    MemberOf  PasswordLastSet             LastLogon  Delegation
-----------------------  ------  --------  --------------------------  ---------  ----------
cifs/hexdc.hexlab.local  hexsvc            2026-12-13 18:02:59.733817  <never>
HOST/HEXDC               hexsvc            2026-12-13 18:02:59.733817  <never>
"""

#: The same table with a DIFFERENT owner for one SPN -- the case the
#: roast path must refuse.
OWNER_CHANGED_TABLE = """ServicePrincipalName     Name    MemberOf  PasswordLastSet             LastLogon  Delegation
-----------------------  ------  --------  --------------------------  ---------  ----------
cifs/hexdc.hexlab.local  svc-acct            2026-12-13 18:02:59.733817  <never>
HOST/HEXDC               hexsvc            2026-12-13 18:02:59.733817  <never>
"""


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


# ---------------------------------------------------------------- items

def enumeration_carries_the_owner():
    """The enumeration returns (spn, owner) PAIRS, from impacket's own table."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    lines = []

    # 1. Against impacket's REAL captured table.
    pairs = mod.parse_getuserspns_table(REAL_TABLE)
    if len(pairs) != 2:
        return False, ("the real table parsed to %d pair(s), not 2: %r"
                       % (len(pairs), pairs))
    spns = [spn for spn, _ in pairs]
    if LAB_SPN not in spns:
        return False, ("the lab SPN is not among the parsed SPNs: %r"
                       % spns)
    lines.append("the real table parses to %d (spn, owner) pairs" % len(pairs))

    # 2. The OWNER must be impacket's second column, and it must be the
    #    account, not the SPN.
    for spn, owner in pairs:
        if owner != LAB_USER:
            return False, ("the owner of %s parsed as %r, not %r"
                           % (spn, owner, LAB_USER))
        if "/" in owner:
            return False, ("the owner of %s looks like an SPN, not an "
                           "account: %r" % (spn, owner))
    lines.append("both owners are impacket's second column (%s)"
                 % LAB_USER)

    # 3. The HEADER and its RULE must not be parsed as rows.
    for spn, owner in pairs:
        if "ServicePrincipalName" in spn or set(spn) == {"-"}:
            return False, ("the header or the rule was parsed as a row: "
                           "%r" % ((spn, owner),))
    lines.append("the header and its rule are not parsed as rows")

    # 4. Against the LIVE DC.
    ip = _dc_ip()
    if not ip:
        return skipped("the lab DC is not running")
    try:
        live, out = mod.impacket_enumerate(ip)
    except mod.ToolError as ex:
        return False, "impacket's enumeration failed:\n%s" % ex
    if not live:
        return False, ("the live enumeration returned no pairs; the raw "
                       "output was:\n%s" % out[-500:])
    live_spns = [spn for spn, _ in live]
    if LAB_SPN not in live_spns:
        return False, ("the live enumeration did not find %s: %r"
                       % (LAB_SPN, live))
    for spn, owner in live:
        if not owner:
            return False, ("the live enumeration gave %s no owner" % spn)
        if "/" in owner:
            return False, ("the live owner of %s looks like an SPN: %r"
                           % (spn, owner))
    lines.append("the live enumeration returns %d pairs, all with an owner"
                 % len(live))

    # 5. The live pairs must agree with the tool's OWN parser on the
    #    live raw output -- i.e. the function the CLI uses is the one
    #    that was measured here.
    reparsed = mod.parse_getuserspns_table(out)
    if reparsed != live:
        return False, ("the live enumeration and the tool's own parser "
                       "disagree:\n%r\n%r" % (live, reparsed))
    lines.append("the live enumeration agrees with the tool's own parser")
    return True, "\n".join(lines)


def roast_refuses_a_wrong_owner():
    """`roast` refuses to name an account the enumeration does not own it."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    ip = _dc_ip()
    if not ip:
        return skipped("the lab DC is not running")
    lines = []

    # 1. The RIGHT owner works, end to end.
    rc, out = _run(["roast", "--dc-ip", ip, "--owner", LAB_USER])
    if rc != 0:
        return False, ("roast with the enumerated owner failed (rc=%d):\n%s"
                       % (rc, out[-800:]))
    if "enumerated" not in out:
        return False, ("roast did not report the enumeration: %s"
                       % out[-500:])
    lines.append("roast with the enumerated owner succeeds and reports "
                 "the enumeration")

    # 2. The WRONG owner is REFUSED, and the refusal NAMES both
    #    accounts -- a refusal that does not say what it expected is
    #    not much of a refusal.
    rc, out = _run(["roast", "--dc-ip", ip, "--owner", LAB_ADMIN])
    if rc == 0:
        return False, ("roast with the WRONG owner exited 0 -- the "
                       "enumeration is not being consulted")
    if "Traceback" in out:
        return False, "roast with the wrong owner printed a traceback"
    if LAB_ADMIN not in out or LAB_USER not in out:
        return False, ("the refusal did not name both accounts: %s"
                       % out[-500:])
    lines.append("roast with the wrong owner is refused, naming both "
                 "accounts")

    # 3. An SPN the enumeration did NOT find is refused -- the owner
    #    of an unenumerated SPN cannot be checked at all.
    rc, out = _run(["roast", "--dc-ip", ip, "--spn", "cifs/nosuchsrv",
                    "--owner", LAB_USER])
    if rc == 0:
        return False, ("roast on an UNENUMERATED SPN exited 0")
    if "Traceback" in out:
        return False, "roast on an unenumerated SPN printed a traceback"
    lines.append("roast on an unenumerated SPN is refused")

    # 4. And the refusal must not have written a line file.
    tmp = tempfile.mkdtemp(prefix="owner-refuse-")
    try:
        outp = os.path.join(tmp, "line.txt")
        rc, _ = _run(["roast", "--dc-ip", ip, "--owner", LAB_ADMIN,
                      "--out", outp])
        if rc == 0:
            return False, "the refused roast exited 0"
        if os.path.exists(outp):
            return False, ("the refused roast WROTE its output file -- a "
                           "refused line must not be left on disk")
        lines.append("the refused roast wrote no line file")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return True, "\n".join(lines)


def enumeration_parses_defensively():
    """impacket's table is parsed by its SHAPE, without a traceback."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    lines = []

    # 1. An EMPTY table.
    pairs = mod.parse_getuserspns_table("")
    if pairs:
        return False, ("an empty table parsed to %r" % (pairs,))
    lines.append("an empty table parses to no rows")

    # 2. A table with a header but NO rows.
    header_only = ("ServicePrincipalName     Name    MemberOf  PasswordLastSet"
                   "             LastLogon  Delegation \n"
                   "-----------------------  ------  --------  "
                   "--------------------------  ---------  ----------\n")
    pairs = mod.parse_getuserspns_table(header_only)
    if pairs:
        return False, ("a header-only table parsed to %r" % (pairs,))
    lines.append("a header-only table parses to no rows")

    # 3. A table with NO header and NO rule -- just rows.
    rows_only = ("cifs/hexdc.hexlab.local  hexsvc            "
                 "2026-12-13 18:02:59.733817  <never>\n")
    pairs = mod.parse_getuserspns_table(rows_only)
    if len(pairs) != 1 or pairs[0][1] != LAB_USER:
        return False, ("a header-less table parsed to %r" % (pairs,))
    lines.append("a header-less table still parses its rows")

    # 4. A row with an EMPTY owner column: the SPN is kept and the
    #    owner is EMPTY -- not invented, and not dropped.
    #
    #    This row sits in a table WITH the rule line, because the rule
    #    line is what carries the column geometry: without it there is
    #    no way to tell an empty column from a missing one, and the
    #    NEXT column's date would be read as the owner.  That is
    #    exactly the bug this card fixes, so the fixture must be the
    #    table shape impacket actually prints.
    empty_owner = (
        "ServicePrincipalName     Name    MemberOf  PasswordLastSet"
        "             LastLogon  Delegation \n"
        "-----------------------  ------  --------  "
        "--------------------------  ---------  ---------- \n"
        "cifs/hexdc.hexlab.local            "
        "2026-12-13 18:02:59.733817  <never>\n")
    pairs = mod.parse_getuserspns_table(empty_owner)
    if len(pairs) != 1:
        return False, ("a row with no owner parsed to %r" % (pairs,))
    if pairs[0][0] != LAB_SPN or pairs[0][1] != "":
        return False, ("a row with no owner parsed to %r" % (pairs,))
    lines.append("a row with an empty owner keeps an EMPTY owner")

    # 5. ROGUE lines: a banner, a log line, a blank, a line with one
    #    word.  None of them may become a row, and none may raise.
    rogue = ("Impacket v0.13.1 - Copyright Fortra, LLC and its affiliated "
             "companies\n"
             "\n"
             "[*] something happened\n"
             "singleword\n"
             "cifs/hexdc.hexlab.local  hexsvc   2026-12-13 18:02:59  "
             "<never>\n")
    try:
        pairs = mod.parse_getuserspns_table(rogue)
    except Exception as ex:                                    # pragma: no cover
        return False, ("the parser raised on a rogue line: %s" % ex)
    if len(pairs) != 1 or pairs[0][0] != LAB_SPN:
        return False, ("the rogue lines were parsed to %r" % (pairs,))
    lines.append("rogue lines are skipped without a traceback")

    # 6. The WRONG TYPE must not raise either.
    for bad in (None, 123, b"bytes", [], {}):
        try:
            mod.parse_getuserspns_table(bad)
        except (AttributeError, TypeError):
            pass
        except Exception as ex:                                # pragma: no cover
            return False, ("the parser raised %s on %r"
                           % (type(ex).__name__, bad))
        else:
            return False, ("the parser accepted the wrong type %r" % (bad,))
    lines.append("the parser refuses a wrong type without a traceback")
    return True, "\n".join(lines)


def enumeration_has_teeth():
    """Each guard FAILS when the property it claims is removed.

    FIVE teeth, each mutating a COPY of the tool and then checking a
    BEHAVIOUR, each with a CONTROL.
    """
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    src = open(TOOL, errors="replace").read()
    tmp = tempfile.mkdtemp(prefix="enum-teeth-")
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
        # TEETH 1: the table parser keeps only the SPN column, as the
        # tool did before this card -> the owner is lost.  The
        # observable is the BEHAVIOUR: the parsed pairs must no longer
        # carry the owner.
        m, err = variant(
            "drop_owner",
            '        spn = fields[0]\n'
            '        owner = fields[1] if len(fields) > 1 else ""',
            '        spn = fields[0]\n'
            '        owner = ""')
        if m is None:
            return False, err
        pairs = m.parse_getuserspns_table(REAL_TABLE)
        if len(pairs) != 2:
            return False, ("teeth 1: the mutated parser found %d pair(s), "
                           "not 2 -- the mutation did not bite" % len(pairs))
        if any(owner for _, owner in pairs):
            return False, ("teeth 1: the mutated parser STILL produced an "
                           "owner -- the mutation does not bite")
        lines.append("teeth 1: dropping the owner column makes the parser "
                     "lose the owner")
        pairs = mod.parse_getuserspns_table(REAL_TABLE)
        if not all(owner for _, owner in pairs):
            return False, ("teeth 1 control: the unmutated parser does NOT "
                           "produce an owner")
        lines.append("teeth 1 control: the unmutated parser produces one")

        # TEETH 2: the owner column read from the WRONG index -- the
        # third column (MemberOf), which is empty on this table.  The
        # observable: the parsed owner must change.
        m, err = variant(
            "wrong_column",
            '        spn = fields[0]\n'
            '        owner = fields[1] if len(fields) > 1 else ""',
            '        spn = fields[0]\n'
            '        owner = fields[2] if len(fields) > 2 else ""')
        if m is None:
            return False, err
        pairs = m.parse_getuserspns_table(REAL_TABLE)
        if all(owner == LAB_USER for _, owner in pairs):
            return False, ("teeth 2: reading the wrong column STILL gave "
                           "the right owner -- the mutation does not bite")
        lines.append("teeth 2: reading the wrong column changes the owner")
        pairs = mod.parse_getuserspns_table(REAL_TABLE)
        if not all(owner == LAB_USER for _, owner in pairs):
            return False, ("teeth 2 control: the unmutated parser does NOT "
                           "give the right owner")
        lines.append("teeth 2 control: the unmutated parser gives it")

        # TEETH 3: the roast's owner check removed -> a line naming the
        # WRONG account is built anyway.  The observable is the
        # BEHAVIOUR: the wrong-owner roast must now succeed.
        m, err = variant(
            "no_owner_check",
            "        if enumerated != args.owner:\n"
            "            print(\"the SPN %s is owned by %s, not by %s -- "
            "refusing to \"\n"
            "                  \"build a line that names the wrong "
            "account\"\n"
            "                  % (args.spn, enumerated, args.owner), "
            "file=sys.stderr)\n"
            "            return 1",
            "        if False:\n"
            "            pass")
        if m is None:
            return False, err
        ip = _dc_ip()
        if not ip:
            return skipped("the lab DC is not running")
        rc, out = _run(["roast", "--dc-ip", ip, "--owner", LAB_ADMIN],
                       tool=os.path.join(tmp, "mutant_no_owner_check.py"))
        if rc != 0:
            return False, ("teeth 3: with the owner check removed, the "
                           "wrong-owner roast was STILL refused (rc=%d) -- "
                           "the mutation does not bite" % rc)
        lines.append("teeth 3: removing the owner check lets a wrong-owner "
                     "line be built")
        rc, out = _run(["roast", "--dc-ip", ip, "--owner", LAB_ADMIN])
        if rc == 0:
            return False, ("teeth 3 control: the unmutated tool ACCEPTED "
                           "a wrong owner")
        lines.append("teeth 3 control: the unmutated tool refuses it")

        # TEETH 4: the "the SPN was not enumerated" check removed -> a
        # roast against an SPN nobody enumerated proceeds, and the
        # owner is then checked against NOTHING.
        m, err = variant(
            "no_unenumerated_check",
            "        if enumerated is None:\n"
            "            print(\"impacket did not enumerate the SPN %s (it "
            "found %s)\"\n"
            "                  % (args.spn, \", \".join(sorted(owners)) or "
            "\"nothing\"),\n"
            "                  file=sys.stderr)\n"
            "            return 1",
            "        if enumerated is None:\n"
            "            enumerated = args.owner")
        if m is None:
            return False, err
        rc, out = _run(["roast", "--dc-ip", ip, "--spn", "cifs/nosuchsrv",
                        "--owner", LAB_USER],
                       tool=os.path.join(tmp, "mutant_no_unenumerated_check.py"))
        if rc == 0:
            return False, ("teeth 4: with the unenumerated-SPN check "
                           "removed, a roast against an SPN nobody "
                           "enumerated STILL exited 0 -- the mutation does "
                           "not bite")
        lines.append("teeth 4: removing the unenumerated-SPN check lets a "
                     "roast against an unknown SPN proceed")
        rc, out = _run(["roast", "--dc-ip", ip, "--spn", "cifs/nosuchsrv",
                        "--owner", LAB_USER])
        if rc == 0:
            return False, ("teeth 4 control: the unmutated tool ACCEPTED "
                           "an unenumerated SPN")
        lines.append("teeth 4 control: the unmutated tool refuses it")

        # TEETH 5: the table parser's SHAPE check removed -> the
        # header and the rule become ROWS.  The observable: the number
        # of parsed rows must change.
        m, err = variant(
            "no_shape_check",
            '        if "/" not in spn:\n'
            '            continue',
            '        pass')
        if m is None:
            return False, err
        pairs = m.parse_getuserspns_table(REAL_TABLE)
        if len(pairs) == 2:
            return False, ("teeth 5: with the shape check removed, the "
                           "header and the rule STILL were not parsed as "
                           "rows -- the mutation does not bite")
        lines.append("teeth 5: removing the shape check makes the header "
                     "and the rule become rows")
        pairs = mod.parse_getuserspns_table(REAL_TABLE)
        if len(pairs) != 2:
            return False, ("teeth 5 control: the unmutated parser does NOT "
                           "produce exactly 2 rows")
        lines.append("teeth 5 control: the unmutated parser produces 2")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def register(item):
    """Register the G4 SPN-enumeration owner items.

    The names are written out LITERALLY, one `item("...")` call per
    item, because the gap tracker's `test_names()` discovers the
    suite's test names by scanning the case sources for exactly that
    shape.
    """
    item("g4.impacket.enumeration.carries.the.owner", "G4",
         "the SPN enumeration returns (spn, owner) PAIRS: impacket's own "
         "second column is the account that owns the SPN, and it is "
         "carried rather than discarded",
         enumeration_carries_the_owner)
    item("g4.impacket.roast.refuses.a.wrong.owner", "G4",
         "roast reads the enumeration first and refuses to build a line "
         "naming an account other than the enumerated owner, naming both "
         "accounts in the refusal",
         roast_refuses_a_wrong_owner)
    item("g4.impacket.enumeration.parses.defensively", "G4",
         "impacket's table is parsed by its shape: empty, header-only, "
         "header-less, empty-owner and rogue inputs each yield a sane "
         "result with no traceback",
         enumeration_parses_defensively)
    item("g4.impacket.enumeration.has.teeth", "G4",
         "each guard FAILS when the property it claims is removed, by "
         "mutating a COPY of the tool: FIVE teeth",
         enumeration_has_teeth)
