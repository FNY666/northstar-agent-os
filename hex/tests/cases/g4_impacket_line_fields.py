"""G4 -- the line's TEXT FIELDS: what the format can and cannot carry.

Marker W3-NEXT-GAP-20261214-0355.

This is the HARDENING card for this window's Kerberoast line.  No OPEN
gap in `work/gaps.jsonl` was feasible on this host (the per-gap
blockers are in the report), so this card took the fallback the brief
names: one narrow, MEASURED negative-path item with teeth.

THE HOLE
--------
The tool builds and reads the mode-13100 line
`$krb5tgs$23$*user$realm$spn*$checksum$edata2`, and it did that by
splitting the line on '$' and demanding EXACTLY EIGHT fields.

That is wrong, and MEASURED 2026-12-14 against hashcat 7.1.2 and
against the live lab DC:

  * **'$' IS A LEGAL CHARACTER IN A sAMAccountName** (MS-ADTS
    2.2.2.2.1.1).  The lab DC was given the account `svc$acct` with an
    SPN; impacket reports it as the owner; and the line that results
    has NINE '$'-separated fields, so the tool's own reader REFUSED
    it -- a REAL roast reported as a FAILED check, with the
    unhelpful "a mode-13100 line has 8 '$'-separated fields, this one
    has 9".

  * The line is '$'-delimited INSIDE the '*...*' raw token, so a '$'
    in the owner SHIFTS every field after it.  hashcat's own parser
    reads the owner as only the text up to the first '$' -- so the
    line about `svc$acct` names the account `svc`.  **The crack is
    unaffected** (hashcat's salt is the ticket's checksum, not the
    owner) but the RECEIPT misnames the account, and this tool's
    whole claim is that its receipt names the right account.

  * The SPN's ':' is escaped to '~' (impacket's own convention,
    `GetUserSPNs.py` writes `spn.replace(':', '~')`) but the reader
    never undid it, so a line about `mssqlsvc/host:1433` read back as
    `mssqlsvc/host~1433` -- a DIFFERENT service name, invented by the
    tool itself.

  * The SIBLING tool `tools/g4/g4_kerberoast_loop.py` did NEITHER:
    it did not escape the ':' at all and it split on '$' the same
    naive way, so the two tools emitted DIFFERENT lines for the same
    ticket.

THE FIX
-------
The reader now locates the fields THE WAY HASHCAT'S PARSER DOES,
read from hashcat's own `src/modules/module_13100.c`:

  * the character at index 12 is the '*', and the RAW TOKEN runs from
    there to the NEXT '*';
  * inside the raw token the owner is between the '*' and the first
    '$', the realm between that '$' and the next '$', and the service
    name is the rest;
  * after the raw token there are EXACTLY two fields: the checksum
    and the data.

And the BUILDER now refuses a name the format cannot carry, with a
reason naming the character -- because a line that misreports the
account it cracked is worse than no line at all.

THE ITEMS
---------
  * g4.impacket.line.fields.match.hashcat
  * g4.impacket.line.refuses.an.unrepresentable.owner
  * g4.impacket.line.spn.round.trips
  * g4.impacket.line.fields.have.teeth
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
LOOP = os.path.join(BASE, "tools", "g4", "g4_kerberoast_loop.py")

# The SKIP sentinel lives in ONE module, so that a skip is never
# mistaken for a pass.  See `tests/skip_verdict.py`.
if HERE not in sys.path:
    sys.path.insert(0, HERE)
from skip_verdict import SKIP, is_skip, skip_reason   # noqa: E402


def skipped(reason):
    """Return the value a test fn must return to be recorded as SKIPPED."""
    return (SKIP, reason)


#: hashcat's OWN shipped example line -- the anchor.
HASHCAT_PASSWORD = "hashcat"


def _load(path=TOOL, name="g4_impacket_ad_toolchain"):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _tool():
    if not os.path.isfile(TOOL):
        return None, "missing: %s" % TOOL
    try:
        return _load(), None
    except Exception as ex:                                    # pragma: no cover
        return None, "the tool does not import: %s" % ex


def _hashcat():
    for d in os.environ.get("PATH", "").split(os.pathsep):
        p = os.path.join(d, "hashcat")
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def _run(args, timeout=600, tool=TOOL):
    cmd = [sys.executable, "-I", tool] + list(args)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


# ---------------------------------------------------------------- items

def line_fields_match_hashcat():
    """The reader locates the fields the way HASHCAT'S PARSER does."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    lines = []
    cipher = bytes(range(64))

    # 1. The canonical line, the way impacket and hashcat both write
    #    it, must still parse exactly as before.
    line = mod.build_hashcat_line("hexsvc", "HEXLAB.LOCAL",
                                  "cifs/hexdc.hexlab.local", 23, cipher)
    parsed = mod.parse_hashcat_line(line)
    if parsed["user"] != "hexsvc":
        return False, ("the canonical line's owner parsed as %r"
                       % parsed["user"])
    if parsed["realm"] != "HEXLAB.LOCAL":
        return False, ("the canonical line's realm parsed as %r"
                       % parsed["realm"])
    if parsed["spn"] != "cifs/hexdc.hexlab.local":
        return False, ("the canonical line's SPN parsed as %r"
                       % parsed["spn"])
    if parsed["etype"] != 23:
        return False, ("the canonical line's etype parsed as %r"
                       % parsed["etype"])
    if parsed["checksum"] != cipher[:16].hex():
        return False, "the canonical line's checksum did not round-trip"
    if parsed["data"] != cipher[16:].hex():
        return False, "the canonical line's data did not round-trip"
    lines.append("the canonical line parses exactly as before")

    # 2. hashcat's OWN example line must parse.
    parsed = mod.parse_hashcat_line(mod.HASHCAT_13100_EXAMPLE)
    if parsed["user"] != "user" or parsed["realm"] != "realm":
        return False, ("hashcat's own example parsed as %r" % parsed)
    if parsed["spn"] != "test/spn":
        return False, ("hashcat's own example's SPN parsed as %r"
                       % parsed["spn"])
    lines.append("hashcat's own shipped example parses")

    # 3. A line whose owner contains a '$' has NINE fields.  hashcat
    #    TOLERATES it (MEASURED: it cracks it), so the reader must not
    #    refuse it -- and it must read the owner the way hashcat
    #    reads it: up to the FIRST '$'.
    #
    #    The EXPECTATION IS HARD-CODED from hashcat's own parser
    #    (src/modules/module_13100.c): the raw token runs to the next
    #    '*', and inside it the owner is what lies between the '*' and
    #    the first '$'.
    dollar_user = "$krb5tgs$23$*svc$acct$HEXLAB.LOCAL$cifs/host*$%s$%s" % (
        "11" * 16, "22" * 32)
    parsed = mod.parse_hashcat_line(dollar_user)
    if parsed["user"] != "svc":
        return False, ("a '$'-bearing owner parsed as %r, not %r"
                       % (parsed["user"], "svc"))
    if parsed["realm"] != "acct":
        return False, ("a '$'-bearing owner's realm parsed as %r, not %r"
                       % (parsed["realm"], "acct"))
    if parsed["spn"] != "HEXLAB.LOCAL$cifs/host":
        return False, ("a '$'-bearing owner's SPN parsed as %r"
                       % parsed["spn"])
    lines.append("a '$' in the owner shifts the fields exactly as "
                 "hashcat's parser shifts them")

    # 4. A line hashcat REJECTS must be refused here too, so the tool
    #    never checks a line that no crack tool could read.  hashcat
    #    rejects a line with a further '$'-separated field after the
    #    data (MEASURED: rc=255), and one whose '*' is missing.
    for bad, why_bad in (
            (dollar_user + "$EXTRA", "a trailing extra field"),
            ("$krb5tgs$23$*user$realm$spn$%s$%s" % ("11" * 16, "22" * 32),
             "a missing '*' after the service name"),
            ("$krb5tgs$23$user$realm$spn*$%s$%s" % ("11" * 16, "22" * 32),
             "a missing '*' before the owner"),
            ("$krb5tgs$xx$*user$realm$spn*$%s$%s" % ("11" * 16, "22" * 32),
             "a non-numeric etype")):
        try:
            mod.parse_hashcat_line(bad)
        except (TypeError, ValueError):
            pass
        except Exception as ex:                                # pragma: no cover
            return False, ("the parser raised %s on %s"
                           % (type(ex).__name__, why_bad))
        else:
            return False, ("the parser ACCEPTED %s, which hashcat "
                           "rejects" % why_bad)
    lines.append("the lines hashcat rejects are refused here too")
    return True, "\n".join(lines)


def line_refuses_an_unrepresentable_owner():
    """A name the format cannot carry is REFUSED, with a reason."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    lines = []
    cipher = bytes(range(64))

    # 1. The '$' case, MEASURED on the live lab DC: the account
    #    `svc$acct` owns an SPN and impacket reports it as the owner.
    #    A line about it would name the account `svc`.
    for label, call in (
            ("owner", lambda v: mod.build_hashcat_line(
                v, "HEXLAB.LOCAL", "cifs/host", 23, cipher)),
            ("realm", lambda v: mod.build_hashcat_line(
                "svc", v, "cifs/host", 23, cipher)),
            ("service name", lambda v: mod.build_hashcat_line(
                "svc", "HEXLAB.LOCAL", v, 23, cipher))):
        try:
            call("has$a$dollar")
        except ValueError as ex:
            if "$" not in str(ex):
                return False, ("the refusal for a $ in the %s did not "
                               "name the character: %s" % (label, ex))
        except Exception as ex:                                # pragma: no cover
            return False, ("a $ in the %s raised %s instead of refusing"
                           % (label, type(ex).__name__))
        else:
            return False, ("a '$' in the %s was ACCEPTED -- the line "
                           "would name a different account" % label)
    lines.append("a '$' in the owner, the realm or the service name is "
                 "refused, naming the character")

    # 2. The '*' case: a '*' inside the owner would END the raw token
    #    early, and hashcat rejects such a line outright.
    try:
        mod.build_hashcat_line("sv*c", "HEXLAB.LOCAL", "cifs/host", 23,
                               cipher)
    except ValueError as ex:
        if "*" not in str(ex):
            return False, ("the refusal for a '*' did not name the "
                           "character: %s" % ex)
    else:
        return False, ("a '*' in the owner was ACCEPTED")
    lines.append("a '*' in the owner is refused, naming the character")

    # 3. The SIBLING tool must refuse the same names, so the two
    #    tools cannot disagree about what a line may say.
    if not os.path.isfile(LOOP):
        return skipped("the sibling tool is not present: %s" % LOOP)
    loop = _load(LOOP, "g4_kerberoast_loop")
    chk, data = cipher[:16], cipher[16:]
    try:
        loop.build_line("svc$acct", "HEXLAB.LOCAL", "cifs/host", chk, data,
                        etype=23)
    except ValueError as ex:
        if "$" not in str(ex):
            return False, ("the sibling's refusal did not name the "
                           "character: %s" % ex)
    else:
        return False, ("the sibling tool ACCEPTED a '$' in the owner")
    lines.append("the sibling tool refuses the same owner")

    # 4. And the refusal must be a CLEAN message from the CLI, not a
    #    traceback.
    tmp = tempfile.mkdtemp(prefix="unrepresentable-")
    try:
        outp = os.path.join(tmp, "line.txt")
        rc, out = _run(["roast", "--dc-ip", "127.0.0.1", "--spn",
                        "cifs/host", "--owner", "svc$acct", "--out", outp])
        if "Traceback" in out:
            return False, ("the CLI printed a traceback for an "
                           "unrepresentable owner:\n%s" % out[-600:])
        if rc == 0:
            return False, ("the CLI exited 0 for an unrepresentable "
                           "owner")
        lines.append("the CLI refuses it with a message and no traceback")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return True, "\n".join(lines)


def line_spn_round_trips():
    """The SPN comes back as it went in -- the ':' escape is undone."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    lines = []
    cipher = bytes(range(64))

    # 1. The ':' in the SPN is escaped on the way in and UNDONE on the
    #    way out.  MEASURED: impacket's own GetUserSPNs.py writes
    #    `spn.replace(':', '~')`.
    for spn in ("cifs/hexdc.hexlab.local", "mssqlsvc/host:1433",
                "oracle/host:1521", "HOST/HEXDC"):
        line = mod.build_hashcat_line("svc", "HEXLAB.LOCAL", spn, 23,
                                      cipher)
        parsed = mod.parse_hashcat_line(line)
        if parsed["spn"] != spn:
            return False, ("the SPN %r came back as %r" % (spn,
                                                           parsed["spn"]))
        if ":" in spn:
            field = line.split("*")[1] if "*" in line else line
            if "~" not in field:
                return False, ("the SPN %r was not escaped" % spn)
    lines.append("every SPN round-trips, escaped and unescaped")

    # 2. The SIBLING tool must produce the SAME line for the same
    #    inputs -- MEASURED, it used to differ, because it did not
    #    escape the ':' at all.
    if not os.path.isfile(LOOP):
        return skipped("the sibling tool is not present: %s" % LOOP)
    loop = _load(LOOP, "g4_kerberoast_loop")
    chk, data = cipher[:16], cipher[16:]
    for spn in ("cifs/hexdc.hexlab.local", "mssqlsvc/host:1433"):
        mine = mod.build_hashcat_line("svc", "HEXLAB.LOCAL", spn, 23,
                                       cipher)
        theirs = loop.build_line("svc", "HEXLAB.LOCAL", spn, chk, data,
                                  etype=23)
        if mine != theirs:
            return False, ("the two tools build DIFFERENT lines for the "
                           "same ticket:\n  %s\n  %s" % (mine, theirs))
        if loop.parse_line(theirs)["spn"] != spn:
            return False, ("the sibling's SPN did not round-trip")
    lines.append("the two tools build byte-identical lines, and the "
                 "sibling's SPN round-trips too")
    return True, "\n".join(lines)


def line_fields_have_teeth():
    """Each guard FAILS when the property it claims is removed.

    FIVE teeth, each mutating a COPY of the tool and then checking a
    BEHAVIOUR, each with a CONTROL.
    """
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    src = open(TOOL, errors="replace").read()
    tmp = tempfile.mkdtemp(prefix="line-teeth-")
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
        dollar_user = "$krb5tgs$23$*svc$acct$HEXLAB.LOCAL$cifs/host*$%s$%s" % (
            "11" * 16, "22" * 32)

        # TEETH 1: the reader goes back to the NAIVE SPLIT -> a line
        # with a '$' in the owner is refused.  The observable is the
        # BEHAVIOUR: the mutant must REFUSE a line hashcat accepts.
        m, err = variant(
            "naive_split",
            '    rest = line[len("$krb5tgs$"):]\n'
            '    etype_str, _, rest = rest.partition("$")',
            '    parts = line.split("$")\n'
            '    if len(parts) != 8:\n'
            '        raise ValueError("a mode-13100 line has 8 '
            "'$'-separated fields, this one has %d\" % len(parts))\n"
            '    etype_str = parts[2]\n'
            '    rest = "$".join(parts[3:])')
        if m is None:
            return False, err
        try:
            m.parse_hashcat_line(dollar_user)
        except ValueError:
            pass
        else:
            return False, ("teeth 1: the naive split did NOT refuse the "
                           "'$'-bearing line -- the mutation does not bite")
        lines.append("teeth 1: the naive split refuses a line hashcat "
                     "accepts")
        try:
            mod.parse_hashcat_line(dollar_user)
        except ValueError:
            return False, ("teeth 1 control: the unmutated reader DOES "
                           "refuse the '$'-bearing line")
        lines.append("teeth 1 control: the unmutated reader accepts it")

        # TEETH 2: the reader stops requiring the '*' that ends the
        # raw token -> a line hashcat REJECTS is accepted.  The
        # observable is the BEHAVIOUR: the mutant must ACCEPT a line
        # hashcat refuses.
        m, err = variant(
            "no_leading_star",
            '    if not rest.startswith("*"):\n'
            "        raise ValueError(\"the user field must start with '*'\")",
            '    if False:\n'
            '        pass')
        if m is None:
            return False, err
        # A line with NO '*' before the owner but WITH the '*' after
        # the service name: the old naive reader accepted it (it only
        # counted 8 fields) and hashcat REJECTS it -- MEASURED:
        # rc=255, "No hashes loaded."
        #
        # The trailing-'*' guard must NOT be the thing that refuses
        # it, or this tooth would be covered by a second guard and
        # would measure nothing.  So the observable is a line whose
        # '*' is present but in the WRONG place -- the leading guard
        # is the only one that can refuse it.
        no_star = "$krb5tgs$23$user$realm$spn*$%s$%s" % ("11" * 16,
                                                           "22" * 32)
        try:
            m.parse_hashcat_line(no_star)
        except ValueError:
            return False, ("teeth 2: without the trailing '*' check the "
                           "line hashcat REJECTS was STILL refused -- the "
                           "mutation does not bite")
        lines.append("teeth 2: without the '*' check a line hashcat "
                     "rejects is accepted")
        try:
            mod.parse_hashcat_line(no_star)
        except ValueError:
            pass
        else:
            return False, ("teeth 2 control: the unmutated reader ACCEPTED "
                           "a line hashcat rejects")
        lines.append("teeth 2 control: the unmutated reader refuses it")

        # TEETH 3: the reader stops requiring the tail to be exactly
        # the checksum and the data -> a line with a trailing extra
        # field is accepted.
        m, err = variant(
            "loose_tail",
            '    if len(fields) != 3:\n'
            '        raise ValueError("a mode-13100 line ends with the '
            'checksum and "\n'
            '                         "the data, so it has 2 fields after '
            'the service "\n'
            '                         "name; this one has %d" '
            '% (len(fields) - 1))',
            '    if len(fields) < 2:\n'
            '        raise ValueError("no tail")')
        if m is None:
            return False, err
        extra = "$krb5tgs$23$*user$realm$spn*$%s$%s$EXTRA" % ("11" * 16,
                                                              "22" * 32)
        try:
            m.parse_hashcat_line(extra)
        except ValueError:
            return False, ("teeth 3: with the tail check loosened the "
                           "extra-field line was STILL refused -- the "
                           "mutation does not bite")
        lines.append("teeth 3: with the tail loosened a line with an "
                     "extra field is accepted")
        try:
            mod.parse_hashcat_line(extra)
        except ValueError:
            pass
        else:
            return False, ("teeth 3 control: the unmutated reader ACCEPTED "
                           "a line with an extra field")
        lines.append("teeth 3 control: the unmutated reader refuses it")

        # TEETH 4: the reader stops UN-ESCAPING the SPN -> the SPN
        # comes back in its escaped form.
        m, err = variant(
            "no_unescape",
            '            "spn": unescape_spn(spn), "checksum": checksum, "data": data}',
            '            "spn": spn, "checksum": checksum, "data": data}')
        if m is None:
            return False, err
        cipher = bytes(range(64))
        line = m.build_hashcat_line("svc", "HEXLAB.LOCAL",
                                     "mssqlsvc/host:1433", 23, cipher)
        parsed = m.parse_hashcat_line(line)
        # The mutant must come back with the SPN STILL ESCAPED: that
        # is the defect the tooth removes.  If it came back
        # un-escaped the mutation would not have bitten.
        if parsed["spn"] == "mssqlsvc/host:1433":
            return False, ("teeth 4: the mutant still un-escaped the SPN "
                           "-- the mutation does not bite")
        if parsed["spn"] != "mssqlsvc/host~1433":
            return False, ("teeth 4: the mutant returned %r, which is "
                           "neither the escaped nor the un-escaped SPN"
                           % parsed["spn"])
        lines.append("teeth 4: without the un-escape the SPN comes back "
                     "in its escaped form")
        line = mod.build_hashcat_line("svc", "HEXLAB.LOCAL",
                                      "mssqlsvc/host:1433", 23, cipher)
        if mod.parse_hashcat_line(line)["spn"] != "mssqlsvc/host:1433":
            return False, ("teeth 4 control: the unmutated reader does NOT "
                           "undo the escape")
        lines.append("teeth 4 control: the unmutated reader undoes it")

        # TEETH 5: the builder stops refusing an unrepresentable
        # owner -> a line that names a DIFFERENT account is built.
        m, err = variant(
            "no_owner_refusal",
            '    for label, value in (("owner", username), ("realm", realm),\n'
            '                         ("service name", spn)):\n'
            '        for bad in "$*":\n'
            '            if bad in value:\n'
            '                raise ValueError(\n'
            '                    "the %s %r contains a %r, which the '
            'mode-13100 line "\n'
            '                    "format cannot carry: the fields are '
            "'$'-delimited, \"\n"
            '                    "so the line would name a DIFFERENT '
            'account"\n'
            '                    % (label, value, bad))',
            '    pass')
        if m is None:
            return False, err
        try:
            built = m.build_hashcat_line("svc$acct", "HEXLAB.LOCAL",
                                          "cifs/host", 23, cipher)
        except ValueError:
            return False, ("teeth 5: the builder STILL refused the '$' "
                           "owner -- the mutation does not bite")
        if built.count("$") != 8:
            return False, ("teeth 5: the mutated builder produced %d '$' "
                           "fields, not the expected 8" % built.count("$"))
        lines.append("teeth 5: without the refusal the builder makes a "
                     "line that names a different account")
        try:
            mod.build_hashcat_line("svc$acct", "HEXLAB.LOCAL", "cifs/host",
                                   23, cipher)
        except ValueError:
            pass
        else:
            return False, ("teeth 5 control: the unmutated builder ACCEPTED "
                           "a '$' owner")
        lines.append("teeth 5 control: the unmutated builder refuses it")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def register(item):
    """Register the G4 line-field items.

    The names are written out LITERALLY, one `item("...")` call per
    item, because the gap tracker's `test_names()` discovers the
    suite's test names by scanning the case sources for exactly that
    shape.
    """
    item("g4.impacket.line.fields.match.hashcat", "G4",
         "the mode-13100 line's fields are located the way HASHCAT'S "
         "OWN parser locates them, read from hashcat's module_13100.c: "
         "the raw token runs to the next '*', the owner is what lies "
         "before the first '$', and the line ends with the checksum "
         "and the data",
         line_fields_match_hashcat)
    item("g4.impacket.line.refuses.an.unrepresentable.owner", "G4",
         "an owner, realm or service name carrying a '$' or a '*' -- "
         "which the '$'-delimited line format cannot carry, and which "
         "would make the line name a DIFFERENT account -- is refused "
         "with a reason naming the character",
         line_refuses_an_unrepresentable_owner)
    item("g4.impacket.line.spn.round.trips", "G4",
         "the SPN's ':' is escaped to '~' on the way into the line "
         "(impacket's own convention) and undone on the way out, so "
         "every SPN round-trips and the two tools build "
         "byte-identical lines",
         line_spn_round_trips)
    item("g4.impacket.line.fields.have.teeth", "G4",
         "each guard FAILS when the property it claims is removed, by "
         "mutating a COPY of the tool: FIVE teeth",
         line_fields_have_teeth)
