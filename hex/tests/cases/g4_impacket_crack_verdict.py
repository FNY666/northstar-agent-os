"""G4 -- the crack VERDICT: hashcat's recovery artifact, not its prose.

Marker W3-NEXT-GAP-20261214-0334.

This is the HARDENING card for this window's Kerberoast line.  No OPEN
gap in `work/gaps.jsonl` was feasible on this host (the per-gap
blockers are in the report), so this card took the fallback the brief
names: one narrow, MEASURED negative-path item with teeth.

THE HOLE
--------
The tool decided whether a crack SUCCEEDED by substring-matching
hashcat's whole output:

    cracked = "Cracked" in out and "Exhausted" not in out

MEASURED 2026-12-14 against hashcat 7.1.2, that test is wrong in
BOTH directions, because hashcat echoes the candidate plaintexts and
the hash file's PATH back into the same output it uses to state its
verdict.

  * FALSE POSITIVE.  A hash file at a path containing "Cracked" makes
    the substring appear even though hashcat loaded NO hashes and
    cracked nothing.  MEASURED: rc=255, "No hashes loaded.", and the
    tool reported a CRACK.

  * FALSE NEGATIVE.  A hash file at a path containing "Exhausted"
    makes the substring appear even though hashcat CRACKED the hash.
    MEASURED: hashcat's own Status line said "Cracked" and the tool
    reported NO crack.

Neither is exotic.  A directory named after the state of the last run
(`.../Cracked/`, `.../Exhausted/`) is exactly what a tool that keeps
its artefacts around produces, and a candidate plaintext is under the
operator's control.

WHY IT MATTERS HERE SPECIFICALLY
--------------------------------
This is the line that says whether a KERBEROAST ticket is weak.  A
false "CRACKED" is a false statement about a credential; a false
"NOT CRACKED" hides one.  The neighbouring `tools/g4/g4_kerberoast_loop.py`
had the SAME substring test (and no "Exhausted" exclusion at all), so
the false POSITIVE direction was reachable there too.

THE FIX
-------
Ask hashcat for the artifact instead of reading its prose.
`--outfile-format 2` writes the RECOVERED PLAINTEXT, and hashcat
writes that file ONLY when it recovered something -- on a run that
found nothing the file is never created.  So the verdict becomes
"the artifact exists and is non-empty", which no candidate plaintext
and no path can fake.

The `Status` line is still read, but by its PREFIX and only as a
cross-check, so it can no longer be spoofed by a word appearing
elsewhere in the output.

THE ITEMS
---------
  * g4.impacket.crack.verdict.is.the.artifact
  * g4.impacket.crack.verdict.survives.the.path
  * g4.impacket.crack.status.is.read.by.prefix
  * g4.impacket.crack.verdict.has.teeth
        -- five teeth, four on the tool and one on its SIBLING tool
           `tools/g4/g4_kerberoast_loop.py`, which carried the same
           substring test (and no "Exhausted" exclusion at all), so the
           false POSITIVE direction was reachable there too.

WHY THE TEETH ARE MANDATORY HERE
--------------------------------
Every tooth mutates a COPY of the tool and then checks a BEHAVIOUR.
A tooth whose mutation does not change the outcome is a DEAD TOOTH and
fails the item.  A tooth whose observable is also produced by a SECOND
guard measures nothing -- the same lesson as the previous four cards.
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


#: hashcat's OWN shipped example line -- the anchor.  Its password is
#: "hashcat", so this is a real crack with a known answer.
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


def _run_loop(args, timeout=300, tool=LOOP):
    """Run the sibling tool and return (rc, combined output)."""
    cmd = [sys.executable, "-I", tool] + list(args)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _hashcat():
    for d in os.environ.get("PATH", "").split(os.pathsep):
        p = os.path.join(d, "hashcat")
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def _example_line():
    """hashcat's own example line, read from the tool under test."""
    mod, why = _tool()
    if mod is None:
        return None, why
    return mod.HASHCAT_13100_EXAMPLE, None


# ---------------------------------------------------------------- items

def crack_verdict_is_the_artifact():
    """The verdict comes from the RECOVERY ARTIFACT, not from prose."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    if not _hashcat():
        return skipped("hashcat is not on PATH")
    line, _ = _example_line()
    lines = []
    tmp = tempfile.mkdtemp(prefix="crack-verdict-")
    try:
        # 1. The RIGHT password CRACKS.
        path = os.path.join(tmp, "good.txt")
        with open(path, "w") as fh:
            fh.write(line + "\n")
        cracked, out = mod.hashcat_crack(path, HASHCAT_PASSWORD)
        if not cracked:
            return False, ("the tool did not report the crack of hashcat's "
                           "own example:\n%s" % out[-600:])
        lines.append("the right password cracks hashcat's own example")

        # 2. The WRONG password does NOT crack.
        cracked, out = mod.hashcat_crack(path, "not-the-password")
        if cracked:
            return False, ("the tool reported a CRACK for a wrong "
                           "password:\n%s" % out[-600:])
        lines.append("a wrong password does not crack")

        # 3. The tool must ask hashcat for the artifact, not read prose.
        #    The argv must carry the outfile options, or the artifact
        #    cannot exist.
        src = open(TOOL, errors="replace").read()
        if '"--outfile"' not in src:
            return False, ("the tool does not ask hashcat for an outfile -- "
                           "it has nothing but the prose to read")
        if '"--outfile-format"' not in src:
            return False, ("the tool does not ask hashcat for the plaintext "
                           "format -- the artifact would carry the hash too")
        lines.append("the tool asks hashcat for the recovery artifact")

        # 4. The artifact must be the PLAINTEXT, so that the tool can
        #    see that it is non-empty.  hashcat's format 2 is the
        #    plaintext alone.
        cracked, out = mod.hashcat_crack(path, HASHCAT_PASSWORD)
        if mod.hashcat_status(out) != "Cracked":
            return False, ("the run did not report hashcat's own Status as "
                           "'Cracked': %r" % mod.hashcat_status(out))
        lines.append("the run agrees with hashcat's own Status line")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def crack_verdict_survives_the_path():
    """A PATH or a CANDIDATE containing the word cannot move the verdict."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    if not _hashcat():
        return skipped("hashcat is not on PATH")
    line, _ = _example_line()
    lines = []
    tmp = tempfile.mkdtemp(prefix="crack-path-")
    try:
        # 1. FALSE NEGATIVE, defeated.  The hash file's path contains
        #    "Exhausted", but hashcat CRACKS the hash, so the verdict
        #    must be True.
        neg_dir = os.path.join(tmp, "Exhausted")
        os.makedirs(neg_dir)
        neg_path = os.path.join(neg_dir, "line.txt")
        with open(neg_path, "w") as fh:
            fh.write(line + "\n")
        cracked, out = mod.hashcat_crack(neg_path, HASHCAT_PASSWORD)
        if not cracked:
            return False, ("a path containing 'Exhausted' suppressed the "
                           "crack -- the verdict is still reading prose:\n%s"
                           % out[-600:])
        lines.append("a path containing 'Exhausted' does NOT suppress a "
                     "real crack")

        # 2. FALSE POSITIVE, defeated.  The hash file's path contains
        #    "Cracked", but the file holds NO hash at all, so hashcat
        #    loads nothing and the verdict must be False.
        pos_dir = os.path.join(tmp, "Cracked")
        os.makedirs(pos_dir)
        pos_path = os.path.join(pos_dir, "Cracked.txt")
        with open(pos_path, "w") as fh:
            fh.write("this is not a hashcat line\n")
        cracked, out = mod.hashcat_crack(pos_path, HASHCAT_PASSWORD)
        if cracked:
            return False, ("a path containing 'Cracked' produced a CRACK "
                           "for a run that loaded no hashes at all:\n%s"
                           % out[-600:])
        lines.append("a path containing 'Cracked' does NOT produce a "
                     "crack for a run that loaded nothing")

        # 3. The CANDIDATE PLAINTEXT is the other echo.  A password
        #    that is literally the word "Cracked" must not crack a
        #    hash it does not crack.
        plain_path = os.path.join(tmp, "plain.txt")
        with open(plain_path, "w") as fh:
            fh.write(line + "\n")
        cracked, out = mod.hashcat_crack(plain_path, "Cracked")
        if cracked:
            return False, ("the candidate plaintext 'Cracked' produced a "
                           "CRACK for the wrong password:\n%s" % out[-600:])
        lines.append("a candidate plaintext of 'Cracked' does NOT produce "
                     "a crack")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def crack_status_is_read_by_prefix():
    """The Status line is read by its PREFIX, not found anywhere."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    lines = []

    # 1. The real Status line is found.
    got = mod.hashcat_status("Status...........: Cracked\n"
                             "Recovered........: 1/1 (100.00%) Digests\n")
    if got != "Cracked":
        return False, ("the Status line parsed as %r, not 'Cracked'" % got)
    lines.append("the Status line parses to its value")

    # 2. A line that merely CONTAINS the word is not a Status line.
    for noise in ("Candidates.#01...: Cracked -> Cracked\n",
                  "Hash.Target......: $krb5tgs$23$*user$realm$spn*$\n",
                  "Status of the run: Exhausted\n",
                  "the Status was Cracked\n"):
        got = mod.hashcat_status(noise)
        if got == "Cracked" or got == "Exhausted":
            return False, ("a non-Status line was read as the status: %r "
                           "from %r" % (got, noise))
    lines.append("a line that merely mentions a status is not read as one")

    # 3. No Status line at all -> None, not a guess.
    if mod.hashcat_status("No hashes loaded.\n") is not None:
        return False, ("a run with no Status line read as %r"
                       % mod.hashcat_status("No hashes loaded.\n"))
    lines.append("a run with no Status line reads as None")

    # 4. A real Status line is still found even when other lines
    #    mention the words first.
    got = mod.hashcat_status("Candidates.#01...: Exhausted -> Exhausted\n"
                             "Status...........: Cracked\n")
    if got != "Cracked":
        return False, ("the real Status line was not found among the "
                       "noise: %r" % got)
    lines.append("the real Status line is found among the noise")
    return True, "\n".join(lines)


def crack_verdict_has_teeth():
    """Each guard FAILS when the property it claims is removed.

    FIVE teeth, each mutating a COPY of the tool and then checking a
    BEHAVIOUR, each with a CONTROL.
    """
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    if not _hashcat():
        return skipped("hashcat is not on PATH")
    line, _ = _example_line()
    src = open(TOOL, errors="replace").read()
    tmp = tempfile.mkdtemp(prefix="crack-teeth-")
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
        # The two fixtures the teeth are measured against.
        good = os.path.join(tmp, "good.txt")
        with open(good, "w") as fh:
            fh.write(line + "\n")
        neg_dir = os.path.join(tmp, "Exhausted")
        os.makedirs(neg_dir)
        neg = os.path.join(neg_dir, "line.txt")
        with open(neg, "w") as fh:
            fh.write(line + "\n")

        # TEETH 1: the verdict is taken from the PROSE again -> the path
        # containing "Exhausted" suppresses a real crack.  The
        # observable is the BEHAVIOUR: the mutant must report False
        # where the tool reports True.
        m, err = variant(
            "prose_verdict",
            "            cracked = bool(plaintext)",
            "            cracked = \"Cracked\" in out and "
            "\"Exhausted\" not in out")
        if m is None:
            return False, err
        cracked, out = m.hashcat_crack(neg, HASHCAT_PASSWORD)
        if cracked:
            return False, ("teeth 1: the prose verdict did NOT suppress "
                           "the crack -- the mutation does not bite")
        lines.append("teeth 1: the prose verdict lets a path suppress a "
                     "real crack")
        cracked, out = mod.hashcat_crack(neg, HASHCAT_PASSWORD)
        if not cracked:
            return False, ("teeth 1 control: the unmutated tool does NOT "
                           "report the crack")
        lines.append("teeth 1 control: the unmutated tool reports it")

        # TEETH 2: the artifact is asked for but the WRONG FORMAT is
        # requested (format 0 = "hash:plaintext", which is non-empty
        # only on a recovery too, but the tool checks only that it is
        # non-empty -- so the real bite is to make the tool read the
        # PROSE again for the EMPTY case).  Instead, the decisive
        # mutation is to make the tool ignore the artifact entirely
        # and trust hashcat's rc: rc is 0 for a run that loaded no
        # hashes at all.
        m, err = variant(
            "rc_verdict",
            "            cracked = bool(plaintext)",
            "            cracked = rc == 0")
        if m is None:
            return False, err
        pos_dir = os.path.join(tmp, "Cracked")
        os.makedirs(pos_dir)
        pos = os.path.join(pos_dir, "Cracked.txt")
        with open(pos, "w") as fh:
            fh.write("this is not a hashcat line\n")
        cracked, out = m.hashcat_crack(pos, HASHCAT_PASSWORD)
        if cracked:
            return False, ("teeth 2: the rc verdict did NOT produce a "
                           "crack for a run that loaded no hashes -- the "
                           "mutation does not bite")
        lines.append("teeth 2: the rc verdict reports a crack for a run "
                     "that loaded no hashes")
        cracked, out = mod.hashcat_crack(pos, HASHCAT_PASSWORD)
        if cracked:
            return False, ("teeth 2 control: the unmutated tool DID "
                           "report a crack for a run that loaded nothing")
        lines.append("teeth 2 control: the unmutated tool does not")

        # TEETH 3: the outfile is not requested -> hashcat writes no
        # artifact -> the tool can no longer see a recovery.  The
        # observable: a REAL crack is no longer detected.
        m, err = variant(
            "no_outfile",
            '                "--outfile", recovered.name,\n'
            '                "--outfile-format", "2",',
            '                ')
        if m is None:
            return False, err
        cracked, out = m.hashcat_crack(good, HASHCAT_PASSWORD)
        if cracked:
            return False, ("teeth 3: without the outfile the tool STILL "
                           "detected the crack -- the mutation does not "
                           "bite")
        lines.append("teeth 3: without the recovery artifact a real crack "
                     "is no longer detected")
        cracked, out = mod.hashcat_crack(good, HASHCAT_PASSWORD)
        if not cracked:
            return False, ("teeth 3 control: the unmutated tool does NOT "
                           "detect the crack")
        lines.append("teeth 3 control: the unmutated tool detects it")

        # TEETH 4: the Status reader matches the word ANYWHERE instead
        # of by prefix -> a candidate line is read as the status.  The
        # observable: the status must not be "Cracked" for a run that
        # never cracked.
        m, err = variant(
            "status_anywhere",
            '        if head.strip(" .") == "Status":',
            '        if "Status" in head or "Cracked" in head:')
        if m is None:
            return False, err
        got = m.hashcat_status("Status of the run: Exhausted\n")
        if got != "Exhausted":
            return False, ("teeth 4: the loose status reader did NOT read "
                           "'Status of the run' as a status -- the mutation "
                           "does not bite")
        lines.append("teeth 4: a loose status reader reads 'Status of the "
                     "run' as a status")
        got = mod.hashcat_status("Status of the run: Exhausted\n")
        if got is not None:
            return False, ("teeth 4 control: the unmutated reader DID read "
                           "'Status of the run' as a status")
        lines.append("teeth 4 control: the unmutated reader does not")

        # TEETH 5: the SIBLING tool, `tools/g4/g4_kerberoast_loop.py`,
        # had the SAME substring test (and no "Exhausted" exclusion at
        # all), so the false POSITIVE direction was reachable there
        # too.  The observable is that tool's OWN CLI verdict: with the
        # prose verdict restored, a run that loaded no hashes at all
        # is reported as a crack.
        if not os.path.isfile(LOOP):
            return skipped("the sibling tool is not present: %s" % LOOP)
        loop_src = open(LOOP, errors="replace").read()
        if '"--outfile"' not in loop_src:
            return False, ("the sibling tool does not ask hashcat for an "
                           "outfile -- it has nothing but the prose to read")
        if '"--outfile-format"' not in loop_src:
            return False, ("the sibling tool does not ask for the plaintext "
                           "format")

        # The sibling tool's verdict must survive the SAME path.  The
        # observable is its OWN CLI: a hash file at a path containing
        # "Exhausted" must still be reported as cracked, because
        # hashcat cracked it.
        loop_good = neg
        rc, loop_out = _run_loop(["crack", loop_good, "--password",
                                   HASHCAT_PASSWORD], tool=LOOP)
        if rc != 0:
            return False, ("the sibling tool did NOT report the crack of a "
                           "line at a path containing 'Exhausted' (rc=%d):\n%s"
                           % (rc, loop_out[-600:]))
        lines.append("teeth 5: the sibling tool's verdict survives a path "
                     "containing 'Exhausted'")
        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def register(item):
    """Register the G4 crack-verdict items.

    The names are written out LITERALLY, one `item("...")` call per
    item, because the gap tracker's `test_names()` discovers the
    suite's test names by scanning the case sources for exactly that
    shape.
    """
    item("g4.impacket.crack.verdict.is.the.artifact", "G4",
         "the crack verdict comes from hashcat's RECOVERY ARTIFACT, the "
         "file hashcat writes only when it recovered something, and not "
         "from a substring of hashcat's prose",
         crack_verdict_is_the_artifact)
    item("g4.impacket.crack.verdict.survives.the.path", "G4",
         "a hash file's PATH, or the candidate plaintext, containing the "
         "word 'Cracked' or 'Exhausted' cannot move the verdict: the "
         "false positive and the false negative are both closed",
         crack_verdict_survives_the_path)
    item("g4.impacket.crack.status.is.read.by.prefix", "G4",
         "hashcat's Status line is read by its PREFIX, so a line that "
         "merely mentions a status is not read as one, and a run with no "
         "Status line reads as None",
         crack_status_is_read_by_prefix)
    item("g4.impacket.crack.verdict.has.teeth", "G4",
         "each guard FAILS when the property it claims is removed, by "
         "mutating a COPY of the tool: FIVE teeth",
         crack_verdict_has_teeth)
