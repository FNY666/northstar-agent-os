"""Round 18: THE FIVE UNOWNED G1/G2 FILE ANALYSERS, AND WHAT THEY DO WITH A WRONG FILE.

WHAT THIS MODULE ASSERTS
-------------------------

Round 17 fixed the ARGUMENT handling of the two round-16 tools.  Round
18 goes to the next layer down -- the five REGISTERED G1/G2 file
analysers that the platform calls with the analyst's path passed
straight through:

    tools/manifest_audit.py      g2.manifest_audit
    tools/ios_ipa_triage.py      g1.ios_ipa_triage
    tools/gguf_template_audit.py g1.gguf_template_audit
    tools/pe_info.py             g1.pe_info
    tools/dotnet_info.py         g1.dotnet_info

THE DEFECT CLASS
----------------

Every one of the five DOCUMENTS an exit-code contract.  Every one of
the five BROKE it, in the same way: a target the tool could not
analyse produced a PYTHON TRACEBACK instead of the stated exit code.

MEASURED 2026-12-14, BEFORE the fix (the RED baseline):

    manifest_audit.py  (no args)                      rc=1  traceback
    manifest_audit.py  (a directory with no manifest) rc=1  traceback
    manifest_audit.py  (a file that is not XML)       rc=1  traceback
    ios_ipa_triage.py  (a file that is not a zip)     rc=1  traceback
    ios_ipa_triage.py  (a zip that is not an IPA)     rc=1  traceback
    gguf_template_audit.py  (a missing file)          rc=1  traceback
    pe_info.py  (no args)                             rc=1  traceback
    dotnet_info.py  (no args)                         rc=1  traceback

IT IS REACHABLE FROM THE PLATFORM, NOT ONLY FROM A TERMINAL
------------------------------------------------------------

MEASURED 2026-12-14 through the platform's OWN authenticated API:

    g2.manifest_audit, a directory target
        job-db00d111c2e2f023  state=failed exit=1 stderr_bytes=674
        stderr.txt: FileNotFoundError: ... '/target/AndroidManifest.xml'

    g1.ios_ipa_triage, an existing file that is not a zip
        job-db8e1928c8fcd0d5  state=failed exit=1 stderr_bytes=599
        stderr.txt: zipfile.BadZipFile: File is not a zip file

The API refuses a path that does not exist and refuses a target of the
wrong KIND, so for a `file`-kind tool the reachable wrong targets are
the ones that EXIST and are not what the tool analyses.  A job that
fails with a stack trace tells the analyst nothing about WHICH of the
many wrong targets they handed it.

THE TEETH
---------
  * every case is checked for the ABSENCE of a traceback AND for a
    SPECIFIC exit code and a message that says WHAT was wrong -- not
    merely "it did not crash";
  * the GOOD PATH is checked to be UNCHANGED: the same real sample
    gives the same answer before and after the fix, so a parser that
    refuses a wrong target has not, in passing, refused to work;
  * three controls plant the OLD code back into a COPY and the same
    check must CATCH it -- a guard that cannot fail proves nothing;
  * the exit-code CONTRACT is read from each tool's own docstring and
    checked against the code, so the two cannot drift apart silently.

WHAT IS NOT ASSERTED
--------------------
  * that any tool FINDS a particular artefact -- the existing
    `ios.ipa.loon.static` and `g6.gguf.chat_template.poisoning` items
    assert that, and they are re-run beside this module.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _common as C                                              # noqa: E402

ROOT = C.BASE
TOOLS = os.path.join(ROOT, "tools")

MANIFEST = os.path.join(TOOLS, "manifest_audit.py")
IPA = os.path.join(TOOLS, "ios_ipa_triage.py")
GGUF = os.path.join(TOOLS, "gguf_template_audit.py")
PE = os.path.join(TOOLS, "pe_info.py")
DOTNET = os.path.join(TOOLS, "dotnet_info.py")

#: The real samples the GOOD PATH is measured on.  These are the
#: platform's own, so the good-path check is about the same bytes the
#: platform's jobs analyse.
REAL_APKTOOL = os.path.join(ROOT, "work", "samples", "round4",
                             "insecurebank", "apktool-out")
REAL_PE = os.path.join(ROOT, "work", "samples", "WindowsTerminal.exe")
REAL_DLL = os.path.join(ROOT, "work", "samples", "dotnet", "de4dot_plain.dll")
REAL_IPA = os.path.join(ROOT, "loon-3.3.6.ipa")


# --------------------------------------------------------------- helpers

def _run(script, args, timeout=300):
    rc, out = C.run([sys.executable, script] + list(args), timeout=timeout)
    return rc, out


def _copy_with(src_path, dst_path, replacements):
    """A copy of `src_path` with `replacements` applied.

    Raises when a replacement does not apply, so a control cannot
    silently become a no-op -- a plant that does not take is a test
    that proves nothing.
    """
    with open(src_path, encoding="utf-8") as fh:
        text = fh.read()
    for old, new in replacements:
        if old not in text:
            raise AssertionError("the plant did not apply: %r is not in %s"
                                 % (old[:70], os.path.basename(src_path)))
        text = text.replace(old, new, 1)
    with open(dst_path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return dst_path


def _wrong_targets(tmp):
    """The wrong targets: a directory with no manifest, a non-zip, a
    non-XML file, a missing path."""
    d = os.path.join(tmp, "wrong")
    os.makedirs(d, exist_ok=True)
    plain_dir = os.path.join(d, "plaindir")
    os.makedirs(plain_dir, exist_ok=True)
    with open(os.path.join(plain_dir, "readme.txt"), "w",
              encoding="utf-8") as fh:
        fh.write("this directory holds no manifest\n")
    notxml = os.path.join(d, "notxml.xml")
    with open(notxml, "w", encoding="utf-8") as fh:
        fh.write("this is not xml at all\n")
    notzip = os.path.join(d, "notzip.ipa")
    with open(notzip, "w", encoding="utf-8") as fh:
        fh.write("this is not a zip\n")
    notanipa = os.path.join(d, "notanipa.zip")
    with zipfile.ZipFile(notanipa, "w") as z:
        z.writestr("hello.txt", "hi\n")
    missing = os.path.join(d, "no-such-file.bin")
    return {"plain_dir": plain_dir, "notxml": notxml, "notzip": notzip,
            "notanipa": notanipa, "missing": missing}


def _cases(tmp):
    """The wrong-input cases, as (label, script, args, want_rc, needle).

    HARD-CODED exit codes and messages.  A needle of `None` means the
    case must merely not crash.
    """
    w = _wrong_targets(tmp)
    return [
        ("manifest: no arguments", MANIFEST, [], 2, "usage:"),
        ("manifest: a directory with no manifest", MANIFEST,
         [w["plain_dir"]], 1, "no AndroidManifest.xml"),
        ("manifest: a file that is not XML", MANIFEST,
         [w["notxml"]], 1, "not an AndroidManifest.xml"),
        ("ipa: a file that is not a zip", IPA,
         [w["notzip"]], 1, "not a zip file"),
        ("ipa: a zip that is not an IPA", IPA,
         [w["notanipa"]], 1, "not an IPA"),
        ("gguf: a missing file", GGUF,
         [w["missing"]], 0, "cannot read the file"),
        ("pe: no arguments", PE, [], 2, "usage:"),
        ("pe: a missing path", PE,
         [w["missing"]], 3, "not found"),
        ("dotnet: no arguments", DOTNET, [], 2, "usage:"),
        ("dotnet: a missing path", DOTNET,
         [w["missing"]], 3, "not found"),
    ]


# ------------------------------------------------------------- the guards

def no_traceback_on_a_wrong_target():
    """A wrong target is ANSWERED, never traced back.

    HARD-CODED: each case exits with the stated code and says what was
    wrong.  NONE of them prints a traceback.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r18-wrong-")
    problems = []
    try:
        for label, script, args, want_rc, needle in _cases(tmp):
            rc, out = _run(script, args)
            lines.append("$ %s %s -> rc=%d"
                         % (os.path.basename(script), " ".join(args), rc))
            lines.extend(out.strip().split("\n")[:2])
            if rc != want_rc:
                problems.append("%s: rc=%d, expected %d"
                                % (label, rc, want_rc))
            if needle and needle not in out:
                problems.append("%s: the message does not say %r"
                                % (label, needle))
            if "Traceback" in out:
                problems.append("%s: produced a TRACEBACK" % label)
                lines.extend(out.strip().split("\n")[-12:])
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def the_good_path_is_unchanged():
    """The fix did not change the ANSWER on a real sample.

    HARD-CODED: the apktool output still yields the package name and
    the DANGEROUS marker; the real PE still yields `format=PE32+` and
    `machine=x86-64`; the real .NET DLL still yields a CLR header; and
    the real IPA still yields its bundle id.  A tool that refuses a
    wrong target must not, in passing, refuse to work.
    """
    lines = []
    problems = []
    try:
        checks = [
            ("manifest", MANIFEST, [REAL_APKTOOL], 0,
             ["package: com.android.insecurebankv2", "<-- DANGEROUS"]),
            ("pe", PE, [REAL_PE], 0,
             ["format=PE32+", "machine=x86-64", "bits=64"]),
            ("dotnet", DOTNET, [REAL_DLL], 0,
             ["clr_rva=0x", "--- metadata tables ---"]),
        ]
        for label, script, args, want_rc, needles in checks:
            if not os.path.exists(args[0]):
                return False, ("the sample %s is absent, so the good "
                               "path cannot be measured" % args[0])
            rc, out = _run(script, args)
            lines.append("$ %s %s -> rc=%d"
                         % (os.path.basename(script),
                            os.path.basename(args[0]), rc))
            lines.extend(out.strip().split("\n")[:3])
            if rc != want_rc:
                problems.append("%s: rc=%d, expected %d"
                                % (label, rc, want_rc))
            for needle in needles:
                if needle not in out:
                    problems.append("%s: the answer no longer carries %r"
                                    % (label, needle))
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        pass


def the_ipa_good_path_is_unchanged():
    """The real IPA still triages.

    HARD-CODED: the platform's own `loon-3.3.6.ipa` still yields its
    bundle id, its minimum OS version, its Mach-O slice count and its
    load-command count.
    """
    lines = []
    problems = []
    try:
        if not os.path.exists(REAL_IPA):
            return False, ("the sample %s is absent, so the good path "
                           "cannot be measured" % REAL_IPA)
        rc, out = _run(IPA, [REAL_IPA], timeout=600)
        lines.append("$ ios_ipa_triage.py loon-3.3.6.ipa -> rc=%d" % rc)
        lines.extend(out.strip().split("\n")[:6])
        if rc != 0:
            problems.append("rc=%d, expected 0" % rc)
        for needle in ("Bundle: com.ruikq.decar", "MinimumOSVersion: 14.0",
                       "Mach-O slices:", "load_commands="):
            if needle not in out:
                problems.append("the answer no longer carries %r" % needle)
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        pass


def the_documented_contract_is_the_code():
    """Each tool's DOCSTRING and its CODE agree on the exit codes.

    TWO properties, both MEASURED:

    (a) NO UNDOCUMENTED CODE.  Every exit code a probe actually
        produces must be one the tool's own docstring names.  A code
        the docstring does not mention is a drift between the contract
        and the behaviour.

    (b) NO UNREACHABLE CLAIM.  Every exit code the docstring names
        must be one the tool can actually produce -- either a probe
        produced it, or the source contains that code as a literal
        `sys.exit(N)`.  A documented code that the source cannot
        produce is a claim about a path that does not exist.

    The docstring's codes are read from the tool's own SOURCE, in the
    `-> exit N` form the five tools now use, so the contract cannot
    drift into prose.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r18-contract-")
    problems = []
    try:
        w = _wrong_targets(tmp)
        # The probes, per tool: (script, args) -> the code it produces.
        probes = {
            "manifest_audit.py": [
                (MANIFEST, []),
                (MANIFEST, [w["plain_dir"]]),
                (MANIFEST, [w["notxml"]]),
                (MANIFEST, [REAL_APKTOOL]),
            ],
            "ios_ipa_triage.py": [
                (IPA, []),
                (IPA, [w["notzip"]]),
                (IPA, [w["notanipa"]]),
                (IPA, [REAL_IPA]),
            ],
            "gguf_template_audit.py": [
                (GGUF, []),
                (GGUF, [w["missing"]]),
            ],
            "pe_info.py": [
                (PE, []),
                (PE, [w["missing"]]),
                (PE, [w["notxml"]]),
                (PE, [REAL_PE]),
            ],
            "dotnet_info.py": [
                (DOTNET, []),
                (DOTNET, [w["missing"]]),
                (DOTNET, [w["notxml"]]),
                (DOTNET, [REAL_DLL]),
            ],
        }
        for script in (MANIFEST, IPA, GGUF, PE, DOTNET):
            name = os.path.basename(script)
            with open(script, encoding="utf-8") as fh:
                src = fh.read()
            doc = src.split('"""')[1] if '"""' in src else ""
            documented = set(int(n) for n in re.findall(r"-> exit (\d)", doc))
            if not documented:
                problems.append("%s states no exit code in its docstring"
                                % name)
                continue
            literals = set(int(n) for n in re.findall(r"exit\((\d)\)", src))
            produced = set()
            for pscript, pargs in probes[name]:
                rc, _ = _run(pscript, pargs)
                produced.add(rc)
            lines.append("%-24s documented=%s  produced=%s  literals=%s"
                         % (name, sorted(documented), sorted(produced),
                            sorted(literals)))
            undocumented = produced - documented
            if undocumented:
                problems.append("%s produced the UNDOCUMENTED code(s) %s"
                                % (name, sorted(undocumented)))
            unreachable = documented - produced - literals
            if unreachable:
                problems.append("%s documents the code(s) %s that neither a "
                                "probe produced nor the source can produce"
                                % (name, sorted(unreachable)))
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# -------------------------------------------------------------- the controls

def control_the_old_manifest_parse_is_caught():
    """The check can FAIL: the OLD manifest parse is caught.

    The OLD parse was `target = sys.argv[1]` followed by an unguarded
    `ET.parse`.  Re-planted into a COPY, a directory with no manifest
    brings back the traceback -- so the guard that passes on the live
    tool FAILS on the copy.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r18-ctl1-")
    problems = []
    try:
        # The OLD code: the bare `sys.argv[1]`, the unguarded
        # directory join, and NO existence check -- so `ET.parse` on a
        # path that is not there raised FileNotFoundError, which is
        # neither a ParseError nor caught.
        old = ('''    target = sys.argv[1] if len(sys.argv) > 1 else None
    if not target:
        print("usage: manifest_audit.py <decoded-dir-or-manifest.xml>")
        sys.exit(2)
    mp = target
    if os.path.isdir(target):
        mp = os.path.join(target, "AndroidManifest.xml")
        if not os.path.isfile(mp):''',
               '''    target = sys.argv[1]
    mp = target
    if os.path.isdir(target):
        mp = os.path.join(target, "AndroidManifest.xml")
        if False:''')
        old2 = ('''    if not os.path.exists(mp):
        print("not found: %s" % mp)
        sys.exit(1)
    try:''',
                '''    try:''')
        copy = _copy_with(MANIFEST, os.path.join(tmp, "m.py"), [old, old2])
        w = _wrong_targets(tmp)
        rc, out = _run(copy, [w["plain_dir"]])
        lines.append("$ <the OLD manifest parse> <a directory> -> rc=%d" % rc)
        lines.extend(out.strip().split("\n")[-6:])
        if "Traceback" not in out:
            problems.append("the OLD parse did NOT produce a traceback -- "
                            "the plant proves nothing")
        # And the live tool still refuses it properly.
        rc2, out2 = _run(MANIFEST, [w["plain_dir"]])
        lines.append("$ <the live tool> <a directory> -> rc=%d" % rc2)
        lines.extend(out2.strip().split("\n")[:2])
        if rc2 != 1 or "Traceback" in out2:
            problems.append("the live tool does not refuse the directory: "
                            "rc=%d" % rc2)
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def control_the_old_ipa_parse_is_caught():
    """The check can FAIL: the OLD IPA parse is caught.

    The OLD parse opened the file with a bare `zipfile.ZipFile(ipa)` and
    let `BadZipFile` escape.  Re-planted into a COPY, the traceback
    comes back.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r18-ctl2-")
    problems = []
    try:
        old = ('''    try:
        z = zipfile.ZipFile(ipa)
    except (zipfile.BadZipFile, OSError) as ex:
        # Not a zip at all -- MEASURED 2026-12-14 (round 18): this was
        # an uncaught `zipfile.BadZipFile` traceback.
        raise ValueError("not a zip file, so not an IPA: %s (%s)"
                         % (ipa, ex))''',
               '''    z = zipfile.ZipFile(ipa)''')
        copy = _copy_with(IPA, os.path.join(tmp, "i.py"), [old])
        w = _wrong_targets(tmp)
        rc, out = _run(copy, [w["notzip"]])
        lines.append("$ <the OLD IPA parse> <a non-zip> -> rc=%d" % rc)
        lines.extend(out.strip().split("\n")[-6:])
        if "Traceback" not in out:
            problems.append("the OLD parse did NOT produce a traceback -- "
                            "the plant proves nothing")
        rc2, out2 = _run(IPA, [w["notzip"]])
        lines.append("$ <the live tool> <a non-zip> -> rc=%d" % rc2)
        lines.extend(out2.strip().split("\n")[:2])
        if rc2 != 1 or "Traceback" in out2:
            problems.append("the live tool does not refuse the non-zip: "
                            "rc=%d" % rc2)
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def control_the_old_gguf_read_is_caught():
    """The check can FAIL: the OLD GGUF read is caught.

    The OLD `inspect()` opened the path with a bare
    `open(path,'rb').read()`.  Re-planted into a COPY, the traceback
    comes back -- and the guard that passes on the live tool FAILS on
    the copy.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r18-ctl3-")
    problems = []
    try:
        old = ('''    try:
        data=open(path,'rb').read()
    except OSError as ex:
        return {'file':path,'error':'cannot read the file: %s'%ex}''',
               '''    data=open(path,'rb').read()''')
        copy = _copy_with(GGUF, os.path.join(tmp, "g.py"), [old])
        w = _wrong_targets(tmp)
        rc, out = _run(copy, [w["missing"]])
        lines.append("$ <the OLD GGUF read> <a missing file> -> rc=%d" % rc)
        lines.extend(out.strip().split("\n")[-6:])
        if "Traceback" not in out:
            problems.append("the OLD read did NOT produce a traceback -- "
                            "the plant proves nothing")
        rc2, out2 = _run(GGUF, [w["missing"]])
        lines.append("$ <the live tool> <a missing file> -> rc=%d" % rc2)
        lines.extend(out2.strip().split("\n")[:4])
        if "Traceback" in out2 or "cannot read the file" not in out2:
            problems.append("the live tool does not report the missing "
                            "file as an error entry")
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def register(item):
    item("wb.catalog.round18.wrong.target", "Hex bench round 18",
         "the five registered G1/G2 file analysers ANSWER a wrong target "
         "-- no arguments, a missing path, a directory with no "
         "manifest, a file that is not XML, a file that is not a zip, a "
         "zip that is not an IPA -- with a stated exit code and a "
         "message, and never with a traceback",
         no_traceback_on_a_wrong_target)
    item("wb.catalog.round18.good.path", "Hex bench round 18",
         "the fix did not change the ANSWER on a real sample: the "
         "apktool output, the real PE and the real .NET DLL still give "
         "the same findings",
         the_good_path_is_unchanged)
    item("wb.catalog.round18.ipa.good.path", "Hex bench round 18",
         "the platform's own loon-3.3.6.ipa still triages: same bundle "
         "id, same minimum OS version, same slice and load-command "
         "counts",
         the_ipa_good_path_is_unchanged)
    item("wb.catalog.round18.contract", "Hex bench round 18",
         "each tool's DOCSTRING and its CODE agree: every exit code the "
         "docstring states is one the code can actually produce",
         the_documented_contract_is_the_code)
    item("wb.catalog.round18.control.old.manifest", "Hex bench round 18",
         "the check can FAIL: the OLD manifest parse re-planted into a "
         "COPY brings back the traceback, while the live tool refuses "
         "the directory with exit 1",
         control_the_old_manifest_parse_is_caught)
    item("wb.catalog.round18.control.old.ipa", "Hex bench round 18",
         "the check can FAIL: the OLD IPA parse re-planted into a COPY "
         "brings back the BadZipFile traceback, while the live tool "
         "refuses the non-zip with exit 1",
         control_the_old_ipa_parse_is_caught)
    item("wb.catalog.round18.control.old.gguf", "Hex bench round 18",
         "the check can FAIL: the OLD GGUF read re-planted into a COPY "
         "brings back the FileNotFoundError traceback, while the live "
         "tool reports it as an error entry",
         control_the_old_gguf_read_is_caught)
