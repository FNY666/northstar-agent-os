"""G4 -- the WINDOWS-SIDE dynamic analysis ON THIS HOST.

The gap is `G4-windows-side-dynamic-analysis-on-this-host`:

    "Windows-side dynamic analysis on this host"
    sample: notepadpp
    blocked_by: "no native arm64 Wine loader"

THE BLOCKER WAS FALSE, AND IT WAS MEASURED FALSE
------------------------------------------------
MEASURED 2026-12-14:

  * The installed `wine64` on this host is the AMD64 build, so its
    loader is x86-64 and cannot load ARM64 Windows code.  THAT is
    what the recorded blocker was seeing.
  * But the arm64 `wine64` package exists, and it ships the loader
    and the server -- two aarch64 ELF binaries -- in 264 KB.  The
    arm64 PE library tree (`/usr/lib/aarch64-linux-gnu/wine/
    aarch64-windows`, 747 DLLs) and the unix drivers (36 `.so`
    files, including `winex11.so`) are ALREADY installed.  So a
    native aarch64 loader IS obtainable on this host.
  * `Xvnc` (a virtual X server) and `xdotool` are installed, so a
    display and synthetic input are obtainable too.

So the gap's blocker text is stale, and the gap is closable here.

WHAT THE CHECKS ASSERT
----------------------
  * the loader is a NATIVE aarch64 one -- an emulated x86-64 loader
    is a different thing and is not accepted;
  * the sample is an ARM64 PE;
  * the app was LAUNCHED and its window appeared;
  * the marker was NOT in the file BEFORE the run -- a marker that
    was already there is not evidence of this run;
  * the marker IS in the file AFTER the run -- the app received the
    synthetic keystrokes and saved;
  * the screenshot was captured and is NOT BLANK -- a capture with
    too few distinct colours, or no non-black pixel, is not
    evidence.

MEASURED 2026-12-14: the round-4 report that the Notepad++ client
area renders SOLID BLACK does NOT reproduce here -- the capture has
4898 distinct colours and 1,151,891 non-black pixels and the editor's
text is legible in it.

THE TEETH
---------
Each tooth mutates the tool's own logic -- not the sample, not the
loader -- and each probe carries EXACTLY ONE defect, so the teeth
cannot mask one another.

THE POLARITY: exit 0 = the DEFECT was DETECTED (the verdict accepted
something it should have rejected); exit 1 = no defect.  A tooth must
not report the defect on the UNMUTATED tool, so the CONTROL's exit
code is 1.
"""
import os
import shutil
import struct
import subprocess
import sys
import tempfile

TESTS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(TESTS))
TOOLS = os.path.join(ROOT, "tools", "g4")
SCRATCH = os.path.join(ROOT, "work")
sys.path.insert(0, TOOLS)

import windows_side as ws  # noqa: E402


def register(item):
    item("g4.windows.side.runs.the.arm64.sample",
         "G4 dynamic analysis",
         "the Windows-side dynamic analysis runs the ARM64 sample under "
         "a NATIVE aarch64 Wine loader, and the typed marker lands in "
         "the file ON DISK",
         check_runs_the_arm64_sample)
    item("g4.windows.side.rejects.a.blank.screenshot",
         "G4 dynamic analysis",
         "a screenshot that is BLANK is not evidence: the receipt must "
         "be rejected when the capture has too few distinct colours",
         check_rejects_a_blank_screenshot)
    item("g4.windows.side.rejects.a.malformed.capture",
         "G4 dynamic analysis",
         "a capture file that is TRUNCATED or has an impossible header "
         "is not a capture at all: it must be REFUSED, not reported as "
         "a blank screen",
         check_rejects_a_malformed_capture)
    item("g4.windows.side.rejects.a.stale.capture",
         "G4 dynamic analysis",
         "a capture that FAILED must not be reported as the PREVIOUS "
         "run's capture: the stale file must be gone and xwd's exit "
         "code must be honoured",
         check_rejects_a_stale_capture)
    item("g4.windows.side.rejects.a.malformed.receipt",
         "G4 dynamic analysis",
         "a MALFORMED receipt is rejected with a reason: a section that "
         "is not a dict, a flag that is not a boolean, or a colour "
         "count that is not a number must not crash the judge or be "
         "read as a success",
         check_rejects_a_malformed_receipt)
    item("g4.windows.side.rejects.an.unfalsifiable.claim",
         "G4 dynamic analysis",
         "a receipt that CLAIMS a native aarch64 loader and an ARM64 "
         "sample must be CHECKED against the files it names: a "
         "wrong-arch loader or sample is not evidence, and a receipt "
         "that names neither is rejected rather than passed in silence",
         check_rejects_an_unfalsifiable_claim)
    item("g4.windows.side.rejects.an.unfalsifiable.marker",
         "G4 dynamic analysis",
         "the BEHAVIOURAL claim must be re-derived from the file on "
         "disk: a receipt saying the marker was typed is not evidence "
         "when the file it names does not contain the marker, is not "
         "there, or is not named at all",
         check_rejects_an_unfalsifiable_marker)
    item("g4.windows.side.rejects.an.untyped.path",
         "G4 dynamic analysis",
         "the judge OPENS the values the receipt names, so those values "
         "must be paths: a path field that is not a path must be "
         "rejected rather than crashing the judge, and one that is a "
         "NUMBER must be refused rather than read as an open FILE "
         "DESCRIPTOR",
         check_rejects_an_untyped_path)
    item("g4.windows.side.checks.have.teeth",
         "G4 dynamic analysis",
         "the Windows-side checks have TEETH: seventeen mutations, each "
         "in a fresh interpreter over a mutated copy, each caught",
         check_teeth)


# ----------------------------------------------------------------- helpers

def _read(name):
    with open(os.path.join(TOOLS, name)) as fh:
        return fh.read()


def _run_in(mods, snippet, timeout=600, extra=None):
    """Run a snippet against MUTATED copies of the tool.

    Returns (rc, output).  `rc == 2` means the mutation was NOT
    APPLIED -- a tooth that could not be planted is not a tooth that
    did not fire.
    """
    scratch = tempfile.mkdtemp(prefix="g4-winside-mut-", dir=SCRATCH)
    try:
        for name in os.listdir(TOOLS):
            if name.endswith(".py"):
                shutil.copyfile(os.path.join(TOOLS, name),
                                os.path.join(scratch, name))
        for name, text in mods.items():
            with open(os.path.join(scratch, name + ".py"), "w") as fh:
                fh.write(text)
        for name, text in mods.items():
            if text == _read(name + ".py"):
                return 2, ("the mutation for %r did NOT change the "
                           "source: the replacement text was not found"
                           % name)
        env = dict(os.environ)
        env["PYTHONPATH"] = scratch
        text = snippet.replace("__SCRATCH_PATH__", scratch)
        for key, val in (extra or {}).items():
            text = text.replace('"__%s__"' % key, '"%s"' % val)
            text = text.replace("__%s__" % key, '"%s"' % val)
        r = subprocess.run([sys.executable, "-c", text],
                           capture_output=True, text=True, timeout=timeout,
                           env=env)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _real_loader():
    """The REAL native aarch64 wine loader on this host, or None.

    The receipt NAMES the loader it used, and the judge re-derives the
    architecture from that file.  So the fixture must name a REAL
    file -- a made-up path would make the re-derivation vacuous.
    """
    return ws.find_wine_loader()


def _real_sample():
    """The REAL ARM64 sample on this host, or None."""
    src = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(ws.__file__)))), ws.SAMPLE_REL)
    exe = os.path.join(src, "notepad++.exe")
    return exe if os.path.exists(exe) else None


def _make_target(marker):
    """Write a REAL file containing the marker, and return its path.

    WHY THIS EXISTS: the judge re-derives the marker claim from the
    file the receipt names.  So a fixture that named no file -- or a
    file without the marker in it -- would be rejected by that guard,
    and then removing some OTHER guard would leave the receipt rejected
    for the WRONG reason, and that tooth would not fire.  Two guards
    on one failure mask each other.  Every fixture must satisfy every
    guard except the one it is testing.
    """
    d = tempfile.mkdtemp(prefix="g4-winside-target-")
    path = os.path.join(d, "g4_target.txt")
    with open(path, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return path


def _good_receipt():
    """A receipt that the verdict must ACCEPT.

    It NAMES the loader, the sample and the target file, because the
    judge re-derives the architecture claims and the MARKER claim from
    those files.  A receipt that named none could not be checked, and
    would be rejected for that reason -- which is correct, but it
    would make this fixture useless as a control.
    """
    return {
        "host": {"loader_arch": "aarch64", "loader": _real_loader()},
        "sample": {"machine": "0xaa64", "path": _real_sample()},
        "run": {"launched": True},
        "file": {"path": _make_target(ws.MARKER), "marker_before": False,
                 "marker_after": True},
        "shot": {"captured": True, "distinct_colours": 4898,
                 "non_black_pixels": 1151891},
        "marker": ws.MARKER,
    }


#: The XWD header layout, as 25 big-endian u32 fields.  The indices
#: are named rather than written as numbers, because a fixture with a
#: wrong index is a fixture that tests the wrong thing -- and it does
#: so SILENTLY.
_XWD = {
    "header_size": 0, "file_version": 1, "pixmap_format": 2,
    "pixmap_depth": 3, "pixmap_width": 4, "pixmap_height": 5,
    "xoffset": 6, "byte_order": 7, "bitmap_unit": 8,
    "bitmap_bit_order": 9, "bitmap_pad": 10, "bits_per_pixel": 11,
    "bytes_per_line": 12, "visual_class": 13, "red_mask": 14,
    "green_mask": 15, "blue_mask": 16, "bits_per_rgb": 17,
    "ncolors": 18, "ncolormap": 19, "window_width": 20,
    "window_height": 21, "window_x": 22, "window_y": 23,
    "window_bdrwidth": 24,
}


def _xwd_bytes(**overrides):
    """Build an XWD file.  The override keys are the FIELD NAMES.

    MEASURED 2026-12-14: the first version of this helper took
    override keys as INDICES, and packed the fields in NAME order
    rather than index order.  Both mistakes are silent -- the file is
    still a structurally valid XWD, it just says the wrong things --
    so the keys are names and the order is the index order.
    """
    fields = dict.fromkeys(_XWD, 0)
    fields.update({
        "header_size": 100, "file_version": 7, "pixmap_format": 2,
        "pixmap_depth": 24, "pixmap_width": 4, "pixmap_height": 2,
        "byte_order": 0, "bitmap_unit": 32, "bitmap_bit_order": 1,
        "bitmap_pad": 32, "bits_per_pixel": 24,
        "bytes_per_line": 4 * 24 // 8, "visual_class": 4,
        "red_mask": 0xFF0000, "green_mask": 0xFF00, "blue_mask": 0xFF,
        "bits_per_rgb": 8, "ncolors": 0, "ncolormap": 256,
        "window_width": 4, "window_height": 2,
    })
    for key, value in overrides.items():
        if key not in fields:
            raise KeyError("no XWD field named %r" % key)
        fields[key] = value
    order = sorted(_XWD.items(), key=lambda kv: kv[1])
    out = struct.pack(">25I", *(fields[name] for name, _ in order))
    # The colour table and the pixels are only GENERATED when the
    # header asks for a reasonable amount of them.  MEASURED
    # 2026-12-14: the first version generated them unconditionally, so
    # the "huge pixmap" fixture tried to build a 10 GB file in memory
    # and the check hung.  A fixture that hangs is not a fixture.
    if fields["ncolors"] <= 4096:
        for _ in range(fields["ncolors"]):
            out += bytes(12)
    width = fields["pixmap_width"]
    height = fields["pixmap_height"]
    bpp = max(1, fields["bits_per_pixel"] // 8)
    if 0 <= width * height <= 65536:
        for y in range(height):
            for x in range(width):
                out += bytes(bpp) if x == 0 else bytes([1] + [2] * (bpp - 1))
    return out


def _write(tmpdir, name, data):
    path = os.path.join(tmpdir, name)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


# ------------------------------------------------------------------ checks

def check_runs_the_arm64_sample():
    """The whole chain runs, and the marker lands on disk."""
    loader = ws.ensure_wine_loader()
    if loader is None:
        return False, ("no native aarch64 wine loader could be obtained "
                       "on this host")
    if ws._elf_arch(loader) != "aarch64":
        return False, ("the loader at %s is %r, not aarch64"
                       % (loader, ws._elf_arch(loader)))
    receipt = ws.run_sample()
    ok, problems = ws.verdict(receipt)
    if not ok:
        return False, ("the run did not produce an admissible receipt: %s"
                       % "; ".join(problems))
    file_info = receipt.get("file") or {}
    shot = receipt.get("shot") or {}
    return True, ("the ARM64 sample ran under the native aarch64 loader; "
                  "the marker was NOT in the file before and IS in it "
                  "after (%d bytes); the capture has %d distinct colours "
                  "and %d non-black pixels"
                  % (file_info.get("bytes", 0), shot.get("distinct_colours", 0),
                     shot.get("non_black_pixels", 0)))


def check_rejects_a_blank_screenshot():
    """A BLANK screenshot is not evidence."""
    receipt = _good_receipt()
    receipt["shot"]["distinct_colours"] = 1
    receipt["shot"]["non_black_pixels"] = 0
    ok, problems = ws.verdict(receipt)
    if ok:
        return False, ("the verdict ACCEPTED a blank screenshot -- a "
                       "capture that is one colour is not evidence")
    if not any("blank" in p or "BLANK" in p for p in problems):
        return False, ("the verdict rejected the blank screenshot for the "
                       "wrong reason: %s" % problems)
    return True, ("a blank screenshot is rejected: %s"
                  % "; ".join(problems))


def check_rejects_a_malformed_capture():
    """A capture file that is not a capture is REFUSED, not blanked.

    MEASURED 2026-12-14: the first version of the XWD reader read
    the header, asked for rows that were not in the file, got empty
    slices, and reported "1 distinct colour, 0 non-black pixels" --
    which is to say, it reported a BLANK CAPTURE for a file that had
    no pixels in it at all.  A truncated file and a genuinely blank
    screen then looked the same, and the falsification check could not
    tell them apart.

    So: a TRUNCATED file, an EMPTY file, a file with an impossible
    header (a byte order the format does not define, a bits-per-pixel
    the format does not define, a row that cannot hold its pixels), a
    header that claims more pixels than the file holds, and a
    MISSING file must all be REFUSED -- returned as None, with no
    traceback -- while a GOOD capture must still be read.
    """
    tmpdir = tempfile.mkdtemp(prefix="g4-winside-cap-", dir=SCRATCH)
    try:
        cases = [
            ("truncated", _xwd_bytes(pixmap_width=1280, pixmap_height=900,
                                    bytes_per_line=2880)[:100]),
            ("empty", b""),
            ("missing", None),
            ("bad byte order", _xwd_bytes(byte_order=7)),
            ("bad bpp", _xwd_bytes(bits_per_pixel=12)),
            ("zero bpp", _xwd_bytes(bits_per_pixel=0)),
            ("zero row", _xwd_bytes(bytes_per_line=0)),
            ("row too small", _xwd_bytes(bytes_per_line=4)),
            ("zero width", _xwd_bytes(pixmap_width=0)),
            ("header too small", _xwd_bytes(header_size=50)),
            ("colour table past eof", _xwd_bytes(ncolors=0xFFFFFF)),
            ("huge pixmap", _xwd_bytes(pixmap_width=100000,
                                       pixmap_height=100000)),
        ]
        problems = []
        for name, data in cases:
            if data is None:
                path = os.path.join(tmpdir, "does-not-exist.xwd")
            else:
                path = _write(tmpdir, name.replace(" ", "-") + ".xwd", data)
            try:
                stats = ws.read_capture(path)
            except Exception as exc:
                problems.append("%s raised %s instead of being refused"
                                % (name, type(exc).__name__))
                continue
            if stats is not None:
                problems.append("%s was ACCEPTED as a capture (%d distinct "
                                "colours) -- a file that is not a capture "
                                "must be refused, not reported as a blank "
                                "screen" % (name,
                                            stats.get("distinct_colours", 0)))
        # And a GOOD capture must still be read, or the hardening has
        # broken the tool rather than tightened it.
        good = _write(tmpdir, "good.xwd", _xwd_bytes())
        stats = ws.read_capture(good)
        if stats is None:
            problems.append("a GOOD capture was refused -- the hardening "
                            "broke the tool")
        elif stats.get("distinct_colours") != 2:
            problems.append("a GOOD capture read %d distinct colours, "
                            "expected 2" % stats.get("distinct_colours", 0))
        if problems:
            return False, "; ".join(problems)
        return True, ("all %d malformed captures were refused with no "
                      "traceback, and a good capture still reads"
                      % len(cases))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _stale_capture_bytes():
    """A capture file that reads as a GOOD capture: many colours.

    This is what a PREVIOUS run leaves behind.  It is deliberately
    NOT blank, so that a tool which mistakes it for this run's
    capture reports a receipt that LOOKS perfect.
    """
    fields = dict.fromkeys(_XWD, 0)
    fields.update({
        "header_size": 100, "file_version": 7, "pixmap_format": 2,
        "pixmap_depth": 24, "pixmap_width": 64, "pixmap_height": 64,
        "byte_order": 0, "bitmap_unit": 32, "bitmap_bit_order": 1,
        "bitmap_pad": 32, "bits_per_pixel": 24, "bytes_per_line": 64 * 3,
        "visual_class": 4, "red_mask": 0xFF0000, "green_mask": 0xFF00,
        "blue_mask": 0xFF, "bits_per_rgb": 8, "ncolors": 0,
        "ncolormap": 256,
    })
    order = sorted(_XWD.items(), key=lambda kv: kv[1])
    raw = struct.pack(">25I", *(fields[name] for name, _ in order))
    pixels = b"".join(bytes([x % 256, y % 256, (x + y) % 256])
                      for y in range(64) for x in range(64))
    return raw + pixels


#: A display that is NOT running.  `:91` is chosen because this
#: host's own displays are `:77` and the lab's, and `xwd` against a
#: dead display exits 1 with "unable to open display".
_DEAD_DISPLAY = ":91"


def check_rejects_a_stale_capture():
    """A capture that FAILED must not be reported as a capture.

    MEASURED 2026-12-14: `capture()` read whatever file happened to
    be at the output path and reported it as THIS run's capture.
    `xwd` writes the file itself, so when it fails -- a dead display,
    a refused connection -- the PREVIOUS run's capture survives on
    disk, and the receipt then said "captured: True" carrying the
    previous run's pixels.

    MEASURED: a capture against a dead display reported **4096
    distinct colours** -- the stale file's -- while `xwd` had exited
    1.

    So a capture against a dead display must:
      * return None (a failed capture, not a capture);
      * and LEAVE NO FILE at the output path that could be mistaken
        for a capture.

    And a capture against a LIVE display must still work, or the
    hardening has broken the tool rather than tightened it.
    """
    tmpdir = tempfile.mkdtemp(prefix="g4-winside-stale-", dir=SCRATCH)
    problems = []
    try:
        out = os.path.join(tmpdir, "shot.xwd")
        # The PREVIOUS run's capture.
        with open(out, "wb") as fh:
            fh.write(_stale_capture_bytes())
        stale = ws.read_capture(out)
        if stale is None:
            return False, ("the fixture is not a real capture: the stale "
                           "file must read as a GOOD capture, or this "
                           "check proves nothing")
        if stale.get("distinct_colours", 0) < ws.MIN_DISTINCT_COLOURS:
            return False, ("the stale fixture has only %d distinct "
                           "colours, so a tool that reported it would "
                           "still fail the blank check -- the fixture "
                           "must look PERFECT"
                           % stale.get("distinct_colours", 0))

        # The capture FAILS: the display is not running.
        stats = ws.capture(_DEAD_DISPLAY, out)
        if stats is not None:
            problems.append("a capture against a dead display was "
                            "REPORTED as a capture (%d distinct colours) "
                            "-- that is the PREVIOUS run's file, not this "
                            "run's evidence" % stats.get("distinct_colours",
                                                         0))
        if os.path.exists(out):
            problems.append("the stale capture file SURVIVED the failed "
                            "capture -- it must be removed, or a later "
                            "read could mistake it for a fresh capture")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    # And a capture against a LIVE display must still work.
    display = ws.start_display()
    if display is None or display[0] is None:
        return False, ("no display could be started on this host, so "
                       "the live half of this check could not run")
    live_path = os.path.join(SCRATCH, "g4-winside-live.xwd")
    try:
        stats = ws.capture(display[0], live_path)
        if stats is None:
            problems.append("a capture against a LIVE display was "
                            "refused -- the hardening broke the tool")
        elif stats.get("width") != 1280 or stats.get("height") != 900:
            problems.append("a capture against a live display is %sx%s, "
                            "expected 1280x900"
                            % (stats.get("width"), stats.get("height")))
    finally:
        try:
            ws.stop_display(display[1])
        except Exception:
            pass
        if os.path.exists(live_path):
            os.unlink(live_path)

    if problems:
        return False, "; ".join(problems)
    return True, ("a failed capture is reported as a failure and leaves "
                  "no stale file behind, and a live capture still works")


#: A receipt that is FINE in every way, used as the base for the
#: malformed-receipt cases.  Each case breaks EXACTLY ONE thing, so
#: each probe carries exactly one defect.
def _malformed_base():
    return _good_receipt()


def check_rejects_a_malformed_receipt():
    """A MALFORMED receipt is rejected with a reason -- not a traceback.

    THE RECEIPT IS UNTRUSTED INPUT.  The tool writes it and then reads
    it back from disk, so it can be truncated, hand-edited, or written
    by an older version of the tool.  A judge that trusts the shape of
    its input does not JUDGE it: it crashes on it, or -- far worse --
    it reads a malformed value as the wrong ANSWER.

    MEASURED 2026-12-14, on the judge as it stood:
      * `shot` was a LIST  -> `AttributeError: 'list' object has no
        attribute 'get'` -- a traceback where a verdict was owed;
      * `distinct_colours` was None -> `TypeError: '<' not supported
        between instances of 'NoneType' and 'int'`;
      * `captured` was the STRING "no" -> the verdict was ok=True with
        ZERO problems, because a non-empty string is truthy: a receipt
        saying the capture FAILED was read as one saying it SUCCEEDED.

    The expectations below are HARD-CODED, one per case, and each case
    breaks exactly one thing.
    """
    cases = [
        # (what is broken, how to break it, what the problems must say)
        ("the shot section is a list",
         lambda r: r.__setitem__("shot", [1, 2, 3]), "shot"),
        ("the shot section is a string",
         lambda r: r.__setitem__("shot", "not a dict"), "shot"),
        ("the host section is a list",
         lambda r: r.__setitem__("host", [1, 2, 3]), "host"),
        ("the run section is a list",
         lambda r: r.__setitem__("run", [1, 2, 3]), "run"),
        ("the file section is a string",
         lambda r: r.__setitem__("file", "nope"), "file"),
        ("distinct_colours is None",
         lambda r: r["shot"].__setitem__("distinct_colours", None),
         "distinct_colours"),
        ("distinct_colours is a string",
         lambda r: r["shot"].__setitem__("distinct_colours", "many"),
         "distinct_colours"),
        ("distinct_colours is a list",
         lambda r: r["shot"].__setitem__("distinct_colours", [1, 2]),
         "distinct_colours"),
        ("captured is the string 'no'",
         lambda r: r["shot"].__setitem__("captured", "no"), "captured"),
        ("launched is the string 'false'",
         lambda r: r["run"].__setitem__("launched", "false"), "launched"),
        ("marker_after is the string 'false'",
         lambda r: r["file"].__setitem__("marker_after", "false"),
         "marker_after"),
    ]
    problems = []
    for name, break_it, must_say in cases:
        receipt = _malformed_base()
        break_it(receipt)
        try:
            ok, found = ws.verdict(receipt)
        except Exception as exc:
            problems.append("%s: the verdict RAISED %s: %s -- a verdict "
                            "was owed"
                            % (name, type(exc).__name__, exc))
            continue
        if ok:
            problems.append("%s: the verdict ACCEPTED a malformed "
                            "receipt (ok=True) -- a malformed receipt has "
                            "verified nothing" % name)
            continue
        blob = " ".join(found)
        if must_say not in blob:
            problems.append("%s: the verdict rejected it but did not say "
                            "what was wrong -- the problems were %r, and "
                            "%r must be among them"
                            % (name, found, must_say))

    # And a receipt that is FINE must still be ACCEPTED, or the
    # hardening has broken the tool rather than tightened it.
    ok, found = ws.verdict(_good_receipt())
    if not ok:
        problems.append("a well-formed receipt was REJECTED (%r) -- the "
                        "hardening broke the tool" % (found,))

    # The judge must not MUTATE the caller's receipt: `main()` prints
    # the receipt it was given, so a judge that rewrote it would change
    # what the operator sees.
    receipt = _good_receipt()
    receipt["shot"]["captured"] = "no"
    ws.verdict(receipt)
    if receipt["shot"]["captured"] != "no":
        problems.append("the verdict MODIFIED the caller's receipt "
                        "(captured is now %r) -- it must judge a COPY"
                        % (receipt["shot"]["captured"],))

    if problems:
        return False, "; ".join(problems)
    return True, ("a malformed receipt is rejected with a reason, never "
                  "a traceback and never a false acceptance, and a "
                  "well-formed receipt is still accepted")


#: The snippet the T8 tooth uses.  The `shot` SECTION is a list.
#:
#: THE OBSERVABLE IS THE VERDICT ITSELF.  This defect is a CRASH, and
#: a crash is not a verdict, so the observable is "did the judge
#: return a verdict at all" -- not "what did it say".
#:
#: Exit 0 = defect detected (the judge crashed instead of judging);
#: exit 1 = no defect (a verdict was returned, and it was a
#: rejection).
_PROBE_BAD_SECTION = r'''
import os
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import windows_side as ws

# The REAL loader and the REAL ARM64 sample on this host.  The receipt
# NAMES them, and the judge re-derives the architecture claims from
# those files, so a probe that named made-up paths would be testing
# something else.
LOADER = ws.find_wine_loader()


def _find_sample():
    """The REAL ARM64 sample, found by walking UP from this file.

    The probe runs against a COPY of the tool in a scratch tree, so
    the copy's own location does not determine the repo root.  The
    sample is found by searching upward for the one path that holds
    it, so the fixture is the REAL file wherever the copy sits.
    """
    here = os.path.dirname(os.path.abspath(ws.__file__))
    for _ in range(6):
        cand = os.path.join(here, ws.SAMPLE_REL, "notepad++.exe")
        if os.path.exists(cand):
            return cand
        here = os.path.dirname(here)
    return None


SAMPLE = _find_sample()


def _make_target_2(marker):
    import tempfile as _tf
    d = _tf.mkdtemp(prefix="g4-winside-target-")
    p = os.path.join(d, "g4_target.txt")
    with open(p, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return p


TARGET = _make_target_2(ws.MARKER)

# The receipt is FINE except that the `shot` SECTION is a LIST.
# `receipt.get("shot") or {}` gives the list, and `shot.get(...)` on
# a list raises AttributeError -- a TRACEBACK where a verdict was
# owed.
receipt = {
    "marker": ws.MARKER,
    "host": {"loader_arch": "aarch64", "loader": LOADER},
    "sample": {"machine": "0xaa64", "path": SAMPLE},
    "run": {"launched": True},
    "file": {"path": TARGET, "marker_before": False, "marker_after": True},
    "shot": [1, 2, 3],
}
try:
    ok, problems = ws.verdict(receipt)
except Exception as exc:
    sys.stderr.write("RAISED %s: %s\n" % (type(exc).__name__, exc))
    # The DEFECT is present: the judge crashed instead of judging.
    sys.exit(0)
sys.stderr.write("PROBLEMS=%s\n" % problems)
# A verdict was returned.  It must also be a REJECTION, because a
# malformed receipt has verified nothing -- and a false ACCEPTANCE is
# a defect of the same kind as the crash, so it exits 0 too.
sys.exit(1 if not ok else 0)
'''


#: The snippet the T9 tooth uses.  The `captured` FIELD is the string
#: "no" -- a receipt saying the capture FAILED.
#:
#: THE OBSERVABLE IS THE VERDICT, and it is a DIFFERENT KIND of
#: observable from T8's: T8 asks "did the judge return a verdict at
#: all", this one asks "did the judge ACCEPT a receipt that says the
#: capture failed".  A probe that watched only "the verdict exists"
#: could not tell a rejection from a false acceptance, so the two
#: teeth would mask one another.
#:
#: MEASURED on the judge as it stood: `captured: "no"` returned
#: ok=True with ZERO problems, because a non-empty string is truthy.
#:
#: Exit 0 = defect detected (the receipt was ACCEPTED); exit 1 = no
#: defect (it was rejected).
_PROBE_BAD_FLAG = r'''
import os
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import windows_side as ws

# The REAL loader and the REAL ARM64 sample on this host.  The receipt
# NAMES them, and the judge re-derives the architecture claims from
# those files, so a probe that named made-up paths would be testing
# something else.
LOADER = ws.find_wine_loader()


def _find_sample():
    """The REAL ARM64 sample, found by walking UP from this file.

    The probe runs against a COPY of the tool in a scratch tree, so
    the copy's own location does not determine the repo root.  The
    sample is found by searching upward for the one path that holds
    it, so the fixture is the REAL file wherever the copy sits.
    """
    here = os.path.dirname(os.path.abspath(ws.__file__))
    for _ in range(6):
        cand = os.path.join(here, ws.SAMPLE_REL, "notepad++.exe")
        if os.path.exists(cand):
            return cand
        here = os.path.dirname(here)
    return None


SAMPLE = _find_sample()


def _make_target_3(marker):
    import tempfile as _tf
    d = _tf.mkdtemp(prefix="g4-winside-target-")
    p = os.path.join(d, "g4_target.txt")
    with open(p, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return p


TARGET = _make_target_3(ws.MARKER)

# The receipt is FINE except that `captured` is the STRING "no".  A
# non-empty string is TRUTHY, so `if not shot.get("captured")` does
# not fire and the receipt is ACCEPTED.
receipt = {
    "marker": ws.MARKER,
    "host": {"loader_arch": "aarch64", "loader": LOADER},
    "sample": {"machine": "0xaa64", "path": SAMPLE},
    "run": {"launched": True},
    "file": {"path": TARGET, "marker_before": False, "marker_after": True},
    "shot": {"captured": "no", "distinct_colours": 4898,
             "non_black_pixels": 1151891},
}
ok, problems = ws.verdict(receipt)
sys.stderr.write("PROBLEMS=%s\n" % problems)
# The DEFECT is present when a receipt that says the capture FAILED
# was ACCEPTED.
sys.exit(0 if ok else 1)
'''


#: The snippet the T10 tooth uses.  `distinct_colours` is None.
#:
#: THE OBSERVABLE IS THE VERDICT, and it is the same KIND as T8's --
#: "did the judge return a verdict at all" -- because this defect is
#: also a CRASH.  T10 and T8 do not mask one another, because they
#: carry DIFFERENT defects and their teeth remove DIFFERENT guards:
#: T8's guard is the section check, T10's is the count check.  If
#: both guards were removed by both mutations, neither tooth could
#: show which guard was load-bearing.
#:
#: MEASURED on the judge as it stood: `distinct_colours: None` raised
#: `TypeError: '<' not supported between instances of 'NoneType' and
#: 'int'`.
#:
#: Exit 0 = defect detected (the judge crashed instead of judging);
#: exit 1 = no defect (a verdict was returned).
_PROBE_BAD_COUNT = r'''
import os
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import windows_side as ws

# The REAL loader and the REAL ARM64 sample on this host.  The receipt
# NAMES them, and the judge re-derives the architecture claims from
# those files, so a probe that named made-up paths would be testing
# something else.
LOADER = ws.find_wine_loader()


def _find_sample():
    """The REAL ARM64 sample, found by walking UP from this file.

    The probe runs against a COPY of the tool in a scratch tree, so
    the copy's own location does not determine the repo root.  The
    sample is found by searching upward for the one path that holds
    it, so the fixture is the REAL file wherever the copy sits.
    """
    here = os.path.dirname(os.path.abspath(ws.__file__))
    for _ in range(6):
        cand = os.path.join(here, ws.SAMPLE_REL, "notepad++.exe")
        if os.path.exists(cand):
            return cand
        here = os.path.dirname(here)
    return None


SAMPLE = _find_sample()


def _make_target_4(marker):
    import tempfile as _tf
    d = _tf.mkdtemp(prefix="g4-winside-target-")
    p = os.path.join(d, "g4_target.txt")
    with open(p, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return p


TARGET = _make_target_4(ws.MARKER)

# The receipt is FINE except that `distinct_colours` is None.  The
# comparison `shot.get("distinct_colours", 0) < MIN_DISTINCT_COLOURS`
# then raises TypeError -- a TRACEBACK where a verdict was owed.
receipt = {
    "marker": ws.MARKER,
    "host": {"loader_arch": "aarch64", "loader": LOADER},
    "sample": {"machine": "0xaa64", "path": SAMPLE},
    "run": {"launched": True},
    "file": {"path": TARGET, "marker_before": False, "marker_after": True},
    "shot": {"captured": True, "distinct_colours": None,
             "non_black_pixels": 1151891},
}
try:
    ok, problems = ws.verdict(receipt)
except Exception as exc:
    sys.stderr.write("RAISED %s: %s\n" % (type(exc).__name__, exc))
    sys.exit(0)
sys.stderr.write("PROBLEMS=%s\n" % problems)
sys.exit(1 if not ok else 0)
'''


#: A REAL target file that really contains the marker, so that the
#: marker claim is SATISFIED in every probe.
#:
#: WHY THIS MATTERS: the judge re-derives the marker claim from the
#: file the receipt names.  If a probe's receipt named no file, the
#: marker guard would REJECT it -- and then removing some OTHER
#: guard would leave the receipt rejected for the WRONG reason, and
#: that tooth would not fire.  Two guards on one failure mask each
#: other.  So every probe must satisfy every guard except the one it
#: is testing.
def _make_target_5(marker):
    """Write a file containing the marker, and return its path."""
    import tempfile as _tf
    d = _tf.mkdtemp(prefix="g4-winside-target-")
    p = os.path.join(d, "g4_target.txt")
    with open(p, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return p

#: The snippet the T11 tooth uses.  The receipt CLAIMS the loader is a
#: native aarch64 one, but NAMES an x86-64 file.
#:
#: THE OBSERVABLE IS THE VERDICT, AND SPECIFICALLY ITS TRUTH VALUE.
#: This defect is a FALSE ACCEPTANCE: the receipt says "aarch64" and
#: the judge believed it.  So the observable is "was it accepted",
#: not "what did it say" -- a crash and a false acceptance are
#: different defects and would need different observables.
#:
#: MEASURED on the judge as it stood: a receipt claiming "aarch64"
#: while naming an x86-64 loader returned ok=True with ZERO problems.
#:
#: Exit 0 = defect detected (the receipt was ACCEPTED); exit 1 = no
#: defect (it was rejected).
_PROBE_WRONG_ARCH_LOADER = r'''
import os
import struct
import sys
import tempfile
sys.path.insert(0, "__SCRATCH_PATH__")
import windows_side as ws

# The REAL loader and the REAL ARM64 sample on this host.
LOADER = ws.find_wine_loader()


def _find_sample():
    """The REAL ARM64 sample, found by walking UP from this file.

    The probe runs against a COPY of the tool in a scratch tree, so
    the copy's own location does not determine the repo root.  The
    sample is found by searching upward for the one path that holds
    it, so the fixture is the REAL file wherever the copy sits.
    """
    here = os.path.dirname(os.path.abspath(ws.__file__))
    for _ in range(6):
        cand = os.path.join(here, ws.SAMPLE_REL, "notepad++.exe")
        if os.path.exists(cand):
            return cand
        here = os.path.dirname(here)
    return None


SAMPLE = _find_sample()


def _make_target_6(marker):
    import tempfile as _tf
    d = _tf.mkdtemp(prefix="g4-winside-target-")
    p = os.path.join(d, "g4_target.txt")
    with open(p, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return p


TARGET = _make_target_6(ws.MARKER)

# A REAL x86-64 ELF to name.  The host's own binaries are aarch64, so
# the fixture is BUILT: a real ELF header with the x86-64 machine,
# written to scratch.
tmp = tempfile.mkdtemp()
wrong = os.path.join(tmp, "x86-64-loader")
head = bytearray(64)
head[0:4] = b"\x7fELF"
struct.pack_into("<H", head, 18, 0x3E)      # EM_X86_64
with open(wrong, "wb") as fh:
    fh.write(bytes(head))

# The receipt CLAIMS aarch64 and NAMES the x86-64 file.
receipt = {
    "marker": ws.MARKER,
    "host": {"loader_arch": "aarch64", "loader": wrong},
    "sample": {"machine": "0xaa64", "path": SAMPLE},
    "run": {"launched": True},
    "file": {"path": TARGET, "marker_before": False, "marker_after": True},
    "shot": {"captured": True, "distinct_colours": 4898,
             "non_black_pixels": 1151891},
}
ok, problems = ws.verdict(receipt)
sys.stderr.write("PROBLEMS=%s\n" % problems)
# The DEFECT is present when a receipt claiming aarch64 over an
# x86-64 loader was ACCEPTED.
sys.exit(0 if ok else 1)
'''


#: The snippet the T12 tooth uses.  The receipt CLAIMS the sample was
#: an ARM64 PE, but NAMES an x86-64 PE.
#:
#: THE OBSERVABLE IS THE VERDICT'S TRUTH VALUE -- the same KIND as
#: T11's, but the defects are DIFFERENT and the guards are DIFFERENT:
#: T11's guard re-derives the LOADER's architecture, T12's guard
#: re-derives the SAMPLE's machine.  If one mutation removed both
#: guards, neither tooth could show which guard was load-bearing.
#:
#: MEASURED on the judge as it stood: a receipt claiming "0xaa64" while
#: naming an x86-64 PE returned ok=True with ZERO problems.
#:
#: Exit 0 = defect detected (the receipt was ACCEPTED); exit 1 = no
#: defect (it was rejected).
_PROBE_WRONG_ARCH_SAMPLE = r'''
import os
import struct
import sys
import tempfile
sys.path.insert(0, "__SCRATCH_PATH__")
import windows_side as ws

LOADER = ws.find_wine_loader()


def _make_target_7(marker):
    import tempfile as _tf
    d = _tf.mkdtemp(prefix="g4-winside-target-")
    p = os.path.join(d, "g4_target.txt")
    with open(p, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return p


TARGET = _make_target_7(ws.MARKER)

# A REAL x86-64 PE to name.  A minimal MZ/PE header with the x86-64
# machine, written to scratch -- the same shape the tool's own
# `_pe_machine` reads.
tmp = tempfile.mkdtemp()
wrong = os.path.join(tmp, "x86-64-sample.exe")
dos = bytearray(0x40)
dos[0:2] = b"MZ"
struct.pack_into("<I", dos, 0x3C, 0x40)
with open(wrong, "wb") as fh:
    fh.write(bytes(dos) + b"PE\x00\x00" + struct.pack("<H", 0x8664))

# The receipt CLAIMS 0xaa64 and NAMES the x86-64 file.
receipt = {
    "marker": ws.MARKER,
    "host": {"loader_arch": "aarch64", "loader": LOADER},
    "sample": {"machine": "0xaa64", "path": wrong},
    "run": {"launched": True},
    "file": {"path": TARGET, "marker_before": False, "marker_after": True},
    "shot": {"captured": True, "distinct_colours": 4898,
             "non_black_pixels": 1151891},
}
ok, problems = ws.verdict(receipt)
sys.stderr.write("PROBLEMS=%s\n" % problems)
sys.exit(0 if ok else 1)
'''


def check_rejects_an_unfalsifiable_claim():
    """A receipt that CLAIMS an architecture must be CHECKED against the file.

    The gap asks for the Windows-side analysis to run under a NATIVE
    aarch64 Wine loader, on an ARM64 PE.  Those are the two claims the
    whole gap rests on.  The judge was reading them straight out of
    the receipt and believing them.

    MEASURED 2026-12-14, on the judge as it stood:
      * a receipt claiming `loader_arch: "aarch64"` while NAMING an
        x86-64 ELF was ACCEPTED with ZERO problems;
      * a receipt claiming `machine: "0xaa64"` while NAMING an x86-64
        PE was ACCEPTED with ZERO problems.

    A claim about a FILE is only worth what the file says.  So the
    judge RE-DERIVES both from the files the receipt names, and the
    expectations below are HARD-CODED.

    The fixtures are REAL files: the tool's own native aarch64 loader
    and the repo's own ARM64 Notepad++ for the good case, and a
    scratch-built x86-64 ELF and PE for the bad ones.  A fixture with
    a made-up path would make the re-derivation vacuous.
    """
    problems = []

    loader = ws.find_wine_loader()
    sample_dir = os.path.join(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(ws.__file__)))), ws.SAMPLE_REL)
    sample = os.path.join(sample_dir, "notepad++.exe")

    if loader is None:
        return False, ("no native aarch64 wine loader could be obtained "
                       "on this host, so the loader claim cannot be "
                       "checked")
    if not os.path.exists(sample):
        return False, ("the ARM64 sample is not at %s, so the sample "
                       "claim cannot be checked" % sample)
    if ws._elf_arch(loader) != "aarch64":
        return False, ("the loader at %s is %r, not aarch64 -- the "
                       "fixture would not be real"
                       % (loader, ws._elf_arch(loader)))
    if ws._pe_machine(sample) != "0xaa64":
        return False, ("the sample at %s is %r, not an ARM64 PE -- the "
                       "fixture would not be real"
                       % (sample, ws._pe_machine(sample)))

    tmpdir = tempfile.mkdtemp(prefix="g4-winside-claim-", dir=SCRATCH)
    try:
        # A REAL x86-64 ELF header.
        wrong_loader = os.path.join(tmpdir, "x86-64-loader")
        head = bytearray(64)
        head[0:4] = b"\x7fELF"
        struct.pack_into("<H", head, 18, 0x3E)
        with open(wrong_loader, "wb") as fh:
            fh.write(bytes(head))
        if ws._elf_arch(wrong_loader) != "x86-64":
            return False, ("the x86-64 ELF fixture is not x86-64 (%r) -- "
                           "the fixture must be real"
                           % ws._elf_arch(wrong_loader))

        # A REAL x86-64 PE header.
        wrong_sample = os.path.join(tmpdir, "x86-64-sample.exe")
        dos = bytearray(0x40)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, 0x40)
        with open(wrong_sample, "wb") as fh:
            fh.write(bytes(dos) + b"PE\x00\x00" + struct.pack("<H", 0x8664))
        if ws._pe_machine(wrong_sample) != "0x8664":
            return False, ("the x86-64 PE fixture is not x86-64 (%r) -- "
                           "the fixture must be real"
                           % ws._pe_machine(wrong_sample))

        cases = [
            # (what is wrong, what must be said)
            ("the loader named is x86-64 while the receipt claims "
             "aarch64", "loader"),
            ("the sample named is x86-64 while the receipt claims "
             "0xaa64", "sample"),
            ("the receipt names no loader at all", "loader"),
            ("the receipt names no sample file at all", "sample"),
        ]

        # 1. the loader claim
        receipt = _good_receipt()
        receipt["host"]["loader"] = wrong_loader
        ok, found = ws.verdict(receipt)
        if ok:
            problems.append("a receipt claiming aarch64 over an x86-64 "
                            "loader was ACCEPTED -- the claim is "
                            "unfalsifiable")
        elif not any("loader" in p for p in found):
            problems.append("the x86-64 loader was rejected but not for "
                            "the loader's sake: %r" % (found,))

        # 2. the sample claim
        receipt = _good_receipt()
        receipt["sample"]["path"] = wrong_sample
        ok, found = ws.verdict(receipt)
        if ok:
            problems.append("a receipt claiming 0xaa64 over an x86-64 PE "
                            "was ACCEPTED -- the claim is unfalsifiable")
        elif not any("sample" in p for p in found):
            problems.append("the x86-64 sample was rejected but not for "
                            "the sample's sake: %r" % (found,))

        # 3. a receipt that names NO loader cannot have its claim
        #    checked, and must not pass in silence.
        receipt = _good_receipt()
        receipt["host"]["loader"] = None
        ok, found = ws.verdict(receipt)
        if ok:
            problems.append("a receipt naming NO loader was ACCEPTED -- "
                            "its claim cannot be checked, and that must "
                            "be said")
        elif not any("loader" in p for p in found):
            problems.append("the loader-less receipt was rejected but "
                            "not for the loader's sake: %r" % (found,))

        # 4. the same for the sample.
        receipt = _good_receipt()
        receipt["sample"]["path"] = None
        ok, found = ws.verdict(receipt)
        if ok:
            problems.append("a receipt naming NO sample was ACCEPTED -- "
                            "its claim cannot be checked, and that must "
                            "be said")
        elif not any("sample" in p for p in found):
            problems.append("the sample-less receipt was rejected but "
                            "not for the sample's sake: %r" % (found,))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    # And the GOOD case must still be accepted, or the hardening has
    # broken the tool rather than tightened it.
    ok, found = ws.verdict(_good_receipt())
    if not ok:
        problems.append("a receipt naming the REAL native aarch64 loader "
                        "and the REAL ARM64 sample was REJECTED (%r) -- "
                        "the hardening broke the tool" % (found,))

    if problems:
        return False, "; ".join(problems)
    return True, ("an architecture claim in the receipt is re-derived "
                  "from the file it names: a wrong-arch loader and a "
                  "wrong-arch sample are both rejected, and a receipt "
                  "that names neither is rejected rather than passed in "
                  "silence")


def check_rejects_an_unfalsifiable_marker():
    """The BEHAVIOURAL claim must be re-derived from the file on disk.

    The gap asks whether the app RECEIVED the synthetic keystrokes and
    SAVED.  The evidence for that is the marker being in the file ON
    DISK.  The receipt says so in `file.marker_after` -- and the judge
    was BELIEVING it.

    MEASURED 2026-12-14, on the judge as it stood:
      * the receipt said `marker_after: True` while the file it named
        did NOT contain the marker -> the judge ACCEPTED it with zero
        problems;
      * the receipt named a target file that was NOT THERE -> the judge
        ACCEPTED it with zero problems;
      * the receipt named NO marker to look for -> the judge ACCEPTED
        it with zero problems.

    All three are the same defect: the behavioural claim is
    unfalsifiable.  This is the claim the whole gap rests on, and it is
    the one a reader is most likely to trust, because it is the one the
    tool itself writes.

    The expectations below are HARD-CODED, one per case.
    """
    problems = []

    # A REAL target file that really contains the marker.
    good_target = _make_target(ws.MARKER)
    # A REAL target file that does NOT contain the marker.
    empty_dir = tempfile.mkdtemp(prefix="g4-winside-marker-", dir=SCRATCH)
    try:
        bare = os.path.join(empty_dir, "g4_target.txt")
        with open(bare, "w") as fh:
            fh.write("DIVA is not the target here.\n")
        missing = os.path.join(empty_dir, "not-there.txt")

        cases = [
            # (what is wrong, what the problems must say)
            ("the marker is NOT in the file the receipt names",
             lambda r: r["file"].__setitem__("path", bare), "marker"),
            ("the target file the receipt names is NOT there",
             lambda r: r["file"].__setitem__("path", missing), "file"),
            ("the receipt names NO target file",
             lambda r: r["file"].__setitem__("path", None), "file"),
            ("the receipt names NO marker to look for",
             lambda r: r.pop("marker", None), "marker"),
        ]

        for name, break_it, must_say in cases:
            receipt = _good_receipt()
            receipt["file"]["path"] = good_target
            break_it(receipt)
            try:
                ok, found = ws.verdict(receipt)
            except Exception as exc:
                problems.append("%s: the verdict RAISED %s: %s -- a "
                                "verdict was owed"
                                % (name, type(exc).__name__, exc))
                continue
            if ok:
                problems.append("%s: the verdict ACCEPTED the receipt -- "
                                "the behavioural claim is unfalsifiable"
                                % name)
                continue
            blob = " ".join(found)
            if must_say not in blob:
                problems.append("%s: the verdict rejected it but did not "
                                "say what was wrong -- the problems were "
                                "%r, and %r must be among them"
                                % (name, found, must_say))

        # And the GOOD case must still be accepted, or the hardening
        # has broken the tool rather than tightened it.
        receipt = _good_receipt()
        receipt["file"]["path"] = good_target
        ok, found = ws.verdict(receipt)
        if not ok:
            problems.append("a receipt naming a REAL target file that "
                            "really contains the marker was REJECTED "
                            "(%r) -- the hardening broke the tool"
                            % (found,))

        # And the LIVE run must still be accepted -- the receipt the
        # tool writes for itself.
        live = ws.run_sample()
        ok, found = ws.verdict(live)
        if not ok:
            problems.append("the tool's OWN live receipt was REJECTED "
                            "(%r) -- the hardening broke the tool"
                            % (found,))
    finally:
        shutil.rmtree(empty_dir, ignore_errors=True)

    if problems:
        return False, "; ".join(problems)
    return True, ("the behavioural claim is re-derived from the file on "
                  "disk: a marker that is not in the file, a file that is "
                  "not there, and a receipt that names neither are all "
                  "rejected, and the tool's own live receipt is still "
                  "accepted")


def check_rejects_an_untyped_path():
    """The values the judge OPENS must be paths.

    The three re-derivation guards added on 2026-12-14 (the loader,
    the sample, the marker) OPEN the value the receipt names.  That
    makes the receipt's path fields a new ATTACK SURFACE, and the
    sanitiser that already existed for the sections, the flags and the
    counts did not cover them.

    MEASURED 2026-12-14, on the judge as it stood:
      * `host.loader` was a LIST -> `TypeError: expected str, bytes or
        os.PathLike object, not list` -- a TRACEBACK where a verdict
        was owed;
      * `sample.path` was a LIST -> the same traceback;
      * `file.path` was a LIST -> the same traceback;
      * `file.path` was a BINARY file -> `UnicodeDecodeError` -- the
        same traceback in a different costume;
      * `file.path` was the INTEGER 3 -> the judge OPENED descriptor 3
        and read whatever it pointed at: a receipt whose descriptor
        happened to hold a file containing the marker was ACCEPTED
        with ZERO problems.

    The INTEGER case is the worst of them, because `open(3)` is not an
    error: it reads an open FILE DESCRIPTOR.  So the receipt did not
    name a file at all -- it named whatever the process happened to
    have open -- and the judge read it as if it were the operator's
    evidence.

    The expectations below are HARD-CODED, one per case, and each case
    breaks exactly one thing.
    """
    problems = []
    good_target = _make_target(ws.MARKER)

    # A REAL binary file, so the "the target file is not text" case
    # names something that exists.
    binary_dir = tempfile.mkdtemp(prefix="g4-winside-untyped-", dir=SCRATCH)
    try:
        binary = os.path.join(binary_dir, "binary.bin")
        with open(binary, "wb") as fh:
            fh.write(b"\xff\xfe\x00\x01" + b"\x00" * 64)

        cases = [
            # (what is wrong, what the problems must say)
            ("the loader the receipt names is a LIST",
             lambda r: r["host"].__setitem__("loader", ["not a path"]),
             "loader"),
            ("the sample the receipt names is a LIST",
             lambda r: r["sample"].__setitem__("path", ["not a path"]),
             "path"),
            ("the target file the receipt names is a LIST",
             lambda r: r["file"].__setitem__("path", ["not a path"]),
             "path"),
            ("the target file the receipt names is a DICT",
             lambda r: r["file"].__setitem__("path", {"not": "a path"}),
             "path"),
            ("the marker the receipt names is the NUMBER 5",
             lambda r: r.__setitem__("marker", 5), "marker"),
            ("the marker the receipt names is a LIST",
             lambda r: r.__setitem__("marker", ["x"]), "marker"),
        ]

        for name, break_it, must_say in cases:
            receipt = _good_receipt()
            receipt["file"]["path"] = good_target
            break_it(receipt)
            try:
                ok, found = ws.verdict(receipt)
            except Exception as exc:
                problems.append("%s: the verdict RAISED %s: %s -- a "
                                "verdict was owed"
                                % (name, type(exc).__name__, exc))
                continue
            if ok:
                problems.append("%s: the verdict ACCEPTED the receipt -- "
                                "an untyped value verified nothing"
                                % name)
                continue
            blob = " ".join(found)
            if must_say not in blob:
                problems.append("%s: the verdict rejected it but did not "
                                "say what was wrong -- the problems were "
                                "%r, and %r must be among them"
                                % (name, found, must_say))

        # THE DESCRIPTOR CASES.  These are the ones that produce a
        # WRONG ANSWER rather than a crash, so they are checked
        # separately and each gets its own fixture.
        #
        # A descriptor is opened on a REAL file that DOES contain the
        # marker: if the judge opened it, the receipt would be
        # ACCEPTED, because the file really does hold the marker.
        good_fd = os.open(good_target, os.O_RDONLY)
        bad_fd = os.open(binary, os.O_RDONLY)
        try:
            for name, fd, must_say in (
                    ("the target file the receipt names is a DESCRIPTOR",
                     good_fd, "DESCRIPTOR"),
                    ("the loader the receipt names is a DESCRIPTOR",
                     good_fd, "DESCRIPTOR")):
                receipt = _good_receipt()
                receipt["file"]["path"] = good_target
                if "loader" in name:
                    receipt["host"]["loader"] = fd
                else:
                    receipt["file"]["path"] = fd
                try:
                    ok, found = ws.verdict(receipt)
                except Exception as exc:
                    problems.append("%s: the verdict RAISED %s: %s -- a "
                                    "verdict was owed"
                                    % (name, type(exc).__name__, exc))
                    continue
                if ok:
                    problems.append("%s: the verdict ACCEPTED the receipt "
                                    "-- the judge READ an open file "
                                    "descriptor the receipt never named"
                                    % name)
                    continue
                blob = " ".join(found)
                if must_say not in blob:
                    problems.append("%s: the verdict rejected it but did "
                                    "not say what was wrong -- the problems "
                                    "were %r, and %r must be among them"
                                    % (name, found, must_say))
        finally:
            os.close(good_fd)
            os.close(bad_fd)

        # A target file that is not TEXT must not crash the judge.
        receipt = _good_receipt()
        receipt["file"]["path"] = binary
        try:
            ok, found = ws.verdict(receipt)
        except Exception as exc:
            problems.append("the target file the receipt names is BINARY: "
                            "the verdict RAISED %s: %s -- a verdict was owed"
                            % (type(exc).__name__, exc))
        else:
            if ok:
                problems.append("the target file the receipt names is "
                                "BINARY: the verdict ACCEPTED the receipt "
                                "-- a binary file cannot hold the marker")
    finally:
        shutil.rmtree(binary_dir, ignore_errors=True)

    # And a well-formed receipt must still be ACCEPTED, or the
    # hardening has broken the tool rather than tightened it.
    receipt = _good_receipt()
    receipt["file"]["path"] = good_target
    ok, found = ws.verdict(receipt)
    if not ok:
        problems.append("a well-formed receipt was REJECTED (%r) -- the "
                        "hardening broke the tool" % (found,))

    if problems:
        return False, "; ".join(problems)
    return True, ("the values the judge opens are checked to be paths: "
                  "an untyped value is rejected with a reason instead of "
                  "crashing the judge, and a NUMBER is refused instead "
                  "of being read as an open file descriptor")


#: The snippet the T13 tooth uses.  The receipt says the marker WAS
#: typed into the file, and names a file that does NOT contain it.
#:
#: THE OBSERVABLE IS THE VERDICT'S TRUTH VALUE.  This defect is a
#: FALSE ACCEPTANCE, so the observable is "was it accepted" -- the
#: same KIND as T11's and T12's.  It is a DIFFERENT defect and a
#: DIFFERENT guard, so it does not mask them: T11 re-derives the
#: loader, T12 the sample, T13 the marker.  If one mutation removed
#: all three guards, no tooth could show which guard was load-bearing.
#:
#: MEASURED on the judge as it stood: a receipt saying
#: `marker_after: True` over a file WITHOUT the marker returned ok=True
#: with ZERO problems.
#:
#: Exit 0 = defect detected (the receipt was ACCEPTED); exit 1 = no
#: defect (it was rejected).
_PROBE_UNFALSIFIABLE_MARKER = r'''
import os
import sys
import tempfile
sys.path.insert(0, "__SCRATCH_PATH__")
import windows_side as ws

LOADER = ws.find_wine_loader()


def _find_sample():
    """The REAL ARM64 sample, found by walking UP from this file."""
    here = os.path.dirname(os.path.abspath(ws.__file__))
    for _ in range(6):
        cand = os.path.join(here, ws.SAMPLE_REL, "notepad++.exe")
        if os.path.exists(cand):
            return cand
        here = os.path.dirname(here)
    return None


SAMPLE = _find_sample()

# A REAL target file that does NOT contain the marker.
tmp = tempfile.mkdtemp()
bare = os.path.join(tmp, "g4_target.txt")
with open(bare, "w") as fh:
    fh.write("DIVA is not the target here.\n")

# The receipt says the marker WAS typed, and names the file that does
# NOT contain it.  Every OTHER guard is satisfied, so the marker claim
# is the only thing wrong.
receipt = {
    "marker": ws.MARKER,
    "host": {"loader_arch": "aarch64", "loader": LOADER},
    "sample": {"machine": "0xaa64", "path": SAMPLE},
    "run": {"launched": True},
    "file": {"path": bare, "marker_before": False, "marker_after": True},
    "shot": {"captured": True, "distinct_colours": 4898,
             "non_black_pixels": 1151891},
}
ok, problems = ws.verdict(receipt)
sys.stderr.write("PROBLEMS=%s\n" % problems)
# The DEFECT is present when a receipt claiming the marker was typed
# over a file WITHOUT it was ACCEPTED.
sys.exit(0 if ok else 1)
'''


#: The snippet the T16 tooth uses.  The receipt names the INTEGER 5 as
#: the marker.
#:
#: THE OBSERVABLE IS "DID THE JUDGE RETURN A VERDICT AT ALL" -- a
#: CRASH, which is a different kind of observable from T15's false
#: acceptance.  The two must not mask one another.
#:
#: Exit 0 = defect detected (the judge crashed); exit 1 = no defect (a
#: verdict was returned, and it was a rejection).
_PROBE_UNTYPED_MARKER = r'''
import os
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import windows_side as ws

LOADER = ws.find_wine_loader()


def _find_sample():
    """The REAL ARM64 sample, found by walking UP from this file."""
    here = os.path.dirname(os.path.abspath(ws.__file__))
    for _ in range(6):
        cand = os.path.join(here, ws.SAMPLE_REL, "notepad++.exe")
        if os.path.exists(cand):
            return cand
        here = os.path.dirname(here)
    return None


SAMPLE = _find_sample()


def _make_target_8(marker):
    import tempfile as _tf
    d = _tf.mkdtemp(prefix="g4-winside-target-")
    p = os.path.join(d, "g4_target.txt")
    with open(p, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return p


TARGET = _make_target_8(ws.MARKER)

# The receipt is FINE except that the marker is the NUMBER 5 rather
# than a string.  `marker not in text` raises TypeError on it.
receipt = {
    "marker": 5,
    "host": {"loader_arch": "aarch64", "loader": LOADER},
    "sample": {"machine": "0xaa64", "path": SAMPLE},
    "run": {"launched": True},
    "file": {"path": TARGET, "marker_before": False, "marker_after": True},
    "shot": {"captured": True, "distinct_colours": 4898,
             "non_black_pixels": 1151891},
}
try:
    ok, problems = ws.verdict(receipt)
except Exception as exc:
    sys.stderr.write("RAISED %s: %s\n" % (type(exc).__name__, exc))
    sys.exit(0)
sys.stderr.write("PROBLEMS=%s\n" % problems)
# A verdict was returned -- and THAT is this probe's observable, so a
# rejection and an acceptance look the SAME here.  This tooth is about
# the CRASH.
sys.exit(1)
'''


#: The snippet the T17 tooth uses.  The receipt names a BINARY file as
#: the target.
#:
#: THE OBSERVABLE IS "DID THE JUDGE RETURN A VERDICT AT ALL" -- a
#: CRASH.  The file is a real file with real bytes that are not valid
#: UTF-8, so a text read raises `UnicodeDecodeError`.
#:
#: Exit 0 = defect detected (the judge crashed); exit 1 = no defect (a
#: verdict was returned, and it was a rejection).
_PROBE_BINARY_TARGET = r'''
import os
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import windows_side as ws

LOADER = ws.find_wine_loader()


def _find_sample():
    """The REAL ARM64 sample, found by walking UP from this file."""
    here = os.path.dirname(os.path.abspath(ws.__file__))
    for _ in range(6):
        cand = os.path.join(here, ws.SAMPLE_REL, "notepad++.exe")
        if os.path.exists(cand):
            return cand
        here = os.path.dirname(here)
    return None


SAMPLE = _find_sample()


def _make_target_9(marker):
    import tempfile as _tf
    d = _tf.mkdtemp(prefix="g4-winside-target-")
    p = os.path.join(d, "g4_target.txt")
    with open(p, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return p


TARGET = _make_target_9(ws.MARKER)

# A REAL binary file: it exists, it can be opened, and its bytes are
# not valid UTF-8.
BINARY = os.path.join(os.path.dirname(TARGET), "g4_binary.bin")
with open(BINARY, "wb") as fh:
    fh.write(b"\xff\xfe\x00\x01" + b"\x00" * 64)

receipt = {
    "marker": ws.MARKER,
    "host": {"loader_arch": "aarch64", "loader": LOADER},
    "sample": {"machine": "0xaa64", "path": SAMPLE},
    "run": {"launched": True},
    "file": {"path": BINARY, "marker_before": False, "marker_after": True},
    "shot": {"captured": True, "distinct_colours": 4898,
             "non_black_pixels": 1151891},
}
try:
    ok, problems = ws.verdict(receipt)
except Exception as exc:
    sys.stderr.write("RAISED %s: %s\n" % (type(exc).__name__, exc))
    sys.exit(0)
sys.stderr.write("PROBLEMS=%s\n" % problems)
# A verdict was returned -- and THAT is this probe's observable, so a
# rejection and an acceptance look the SAME here.  This tooth is about
# the CRASH.
sys.exit(1)
'''


# ------------------------------------------------------------------- teeth
#: The probes.  Each one presents the verdict with EXACTLY ONE defect.

#: The snippet the T14 tooth uses.  The receipt names a LIST where a
#: path belongs.
#:
#: THE OBSERVABLE IS "DID THE JUDGE RETURN A VERDICT AT ALL".  This
#: defect is a CRASH, and a crash is not a verdict -- so the observable
#: cannot be the verdict's truth value, because there is no verdict.
#: That is a DIFFERENT KIND of observable from T9's, which watches
#: whether a malformed receipt was ACCEPTED.  If this probe watched
#: only "the verdict exists", it could not tell a crash from a
#: rejection, so the two teeth would mask one another.
#:
#: MEASURED on the judge as it stood: a receipt whose `host.loader` was
#: a list raised `TypeError: expected str, bytes or os.PathLike object,
#: not list`.
#:
#: Exit 0 = defect detected (the judge crashed instead of judging);
#: exit 1 = no defect (a verdict was returned, and it was a rejection).
_PROBE_UNTYPED_PATH = r'''
import os
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import windows_side as ws

LOADER = ws.find_wine_loader()


def _find_sample():
    """The REAL ARM64 sample, found by walking UP from this file."""
    here = os.path.dirname(os.path.abspath(ws.__file__))
    for _ in range(6):
        cand = os.path.join(here, ws.SAMPLE_REL, "notepad++.exe")
        if os.path.exists(cand):
            return cand
        here = os.path.dirname(here)
    return None


SAMPLE = _find_sample()


def _make_target_10(marker):
    import tempfile as _tf
    d = _tf.mkdtemp(prefix="g4-winside-target-")
    p = os.path.join(d, "g4_target.txt")
    with open(p, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return p


TARGET = _make_target_10(ws.MARKER)

# The receipt is FINE except that the loader the receipt NAMES is a
# LIST rather than a path.  `open()` raises TypeError on it, so the
# judge CRASHES instead of judging.
receipt = {
    "marker": ws.MARKER,
    "host": {"loader_arch": "aarch64", "loader": ["not a path"]},
    "sample": {"machine": "0xaa64", "path": SAMPLE},
    "run": {"launched": True},
    "file": {"path": TARGET, "marker_before": False, "marker_after": True},
    "shot": {"captured": True, "distinct_colours": 4898,
             "non_black_pixels": 1151891},
}
try:
    ok, problems = ws.verdict(receipt)
except Exception as exc:
    sys.stderr.write("RAISED %s: %s\n" % (type(exc).__name__, exc))
    # The DEFECT is present: the judge crashed instead of judging.
    sys.exit(0)
sys.stderr.write("PROBLEMS=%s\n" % problems)
# A verdict was returned -- and THAT is this probe's observable, so a
# rejection and an acceptance look the SAME here.  This tooth is about
# the CRASH; the false-acceptance face of an untyped path is T15's,
# and it has its own observable.
sys.exit(1)
'''


#: The snippet the T15 tooth uses.  The receipt names an open FILE
#: DESCRIPTOR where a path belongs.
#:
#: THE OBSERVABLE IS THE VERDICT'S TRUTH VALUE, and it is a DIFFERENT
#: KIND from T14's: T14's defect is a CRASH, this one's is a FALSE
#: ACCEPTANCE -- and a false acceptance is WORSE, because it does not
#: announce itself.  The two teeth must not mask one another, so this
#: one watches the verdict and T14 watches the crash.
#:
#: The fixture is a descriptor on a REAL file that DOES contain the
#: marker: `open(fd)` READS that file, so if the judge treats the
#: number as a path it reads the file, finds the marker, and ACCEPTS.
#: The receipt named no file at all -- it named a descriptor -- so an
#: acceptance is a false acceptance.
#:
#: MEASURED on the judge as it stood: a receipt whose `file.path` was
#: an integer was ACCEPTED with ZERO problems.
#:
#: Exit 0 = defect detected (the receipt was ACCEPTED); exit 1 = no
#: defect (it was rejected).
_PROBE_DESCRIPTOR_PATH = r'''
import os
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import windows_side as ws

LOADER = ws.find_wine_loader()


def _find_sample():
    """The REAL ARM64 sample, found by walking UP from this file."""
    here = os.path.dirname(os.path.abspath(ws.__file__))
    for _ in range(6):
        cand = os.path.join(here, ws.SAMPLE_REL, "notepad++.exe")
        if os.path.exists(cand):
            return cand
        here = os.path.dirname(here)
    return None


SAMPLE = _find_sample()


def _make_target_11(marker):
    import tempfile as _tf
    d = _tf.mkdtemp(prefix="g4-winside-target-")
    p = os.path.join(d, "g4_target.txt")
    with open(p, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return p


TARGET = _make_target_11(ws.MARKER)

# The descriptor is opened on a file that DOES contain the marker, so
# an acceptance cannot be blamed on the content: the receipt named no
# file at all, it named a descriptor.
FD = os.open(TARGET, os.O_RDONLY)

receipt = {
    "marker": ws.MARKER,
    "host": {"loader_arch": "aarch64", "loader": LOADER},
    "sample": {"machine": "0xaa64", "path": SAMPLE},
    "run": {"launched": True},
    "file": {"path": FD, "marker_before": False, "marker_after": True},
    "shot": {"captured": True, "distinct_colours": 4898,
             "non_black_pixels": 1151891},
}
ok, problems = ws.verdict(receipt)
sys.stderr.write("PROBLEMS=%s\n" % problems)
# The DEFECT is present when the receipt was ACCEPTED: the judge read
# an open file descriptor the receipt never named.
sys.exit(0 if ok else 1)
'''

_PROBE_LOADER = r'''
import os
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import windows_side as ws

# The REAL loader and the REAL ARM64 sample on this host.  The receipt
# NAMES them, and the judge re-derives the architecture claims from
# those files, so a probe that named made-up paths would be testing
# something else.
LOADER = ws.find_wine_loader()


def _find_sample():
    """The REAL ARM64 sample, found by walking UP from this file.

    The probe runs against a COPY of the tool in a scratch tree, so
    the copy's own location does not determine the repo root.  The
    sample is found by searching upward for the one path that holds
    it, so the fixture is the REAL file wherever the copy sits.
    """
    here = os.path.dirname(os.path.abspath(ws.__file__))
    for _ in range(6):
        cand = os.path.join(here, ws.SAMPLE_REL, "notepad++.exe")
        if os.path.exists(cand):
            return cand
        here = os.path.dirname(here)
    return None


SAMPLE = _find_sample()


def _make_target_12(marker):
    import tempfile as _tf
    d = _tf.mkdtemp(prefix="g4-winside-target-")
    p = os.path.join(d, "g4_target.txt")
    with open(p, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return p


TARGET = _make_target_12(ws.MARKER)

# The receipt is FINE except that the wine loader is NOT a native
# aarch64 one.  An emulated or x86-64 loader is a different thing and
# must be REJECTED.
receipt = {
    "marker": ws.MARKER,
    "host": {"loader_arch": "x86-64", "loader": LOADER},
    "sample": {"machine": "0xaa64", "path": SAMPLE},
    "run": {"launched": True},
    "file": {"path": TARGET, "marker_before": False, "marker_after": True},
    "shot": {"captured": True, "distinct_colours": 4898,
             "non_black_pixels": 1151891},
}
ok, problems = ws.verdict(receipt)
sys.stderr.write("PROBLEMS=%s\n" % problems)
sys.exit(0 if ok else 1)
'''

_PROBE_MARKER_BEFORE = r'''
import os
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import windows_side as ws

# The REAL loader and the REAL ARM64 sample on this host.  The receipt
# NAMES them, and the judge re-derives the architecture claims from
# those files, so a probe that named made-up paths would be testing
# something else.
LOADER = ws.find_wine_loader()


def _find_sample():
    """The REAL ARM64 sample, found by walking UP from this file.

    The probe runs against a COPY of the tool in a scratch tree, so
    the copy's own location does not determine the repo root.  The
    sample is found by searching upward for the one path that holds
    it, so the fixture is the REAL file wherever the copy sits.
    """
    here = os.path.dirname(os.path.abspath(ws.__file__))
    for _ in range(6):
        cand = os.path.join(here, ws.SAMPLE_REL, "notepad++.exe")
        if os.path.exists(cand):
            return cand
        here = os.path.dirname(here)
    return None


SAMPLE = _find_sample()


def _make_target_13(marker):
    import tempfile as _tf
    d = _tf.mkdtemp(prefix="g4-winside-target-")
    p = os.path.join(d, "g4_target.txt")
    with open(p, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return p


TARGET = _make_target_13(ws.MARKER)

# The receipt is FINE except that the marker was ALREADY in the file
# before the run.  A marker that was already there is not evidence of
# THIS run, so the verdict must REJECT it.
receipt = {
    "marker": ws.MARKER,
    "host": {"loader_arch": "aarch64", "loader": LOADER},
    "sample": {"machine": "0xaa64", "path": SAMPLE},
    "run": {"launched": True},
    "file": {"path": TARGET, "marker_before": True, "marker_after": True},
    "shot": {"captured": True, "distinct_colours": 4898,
             "non_black_pixels": 1151891},
}
ok, problems = ws.verdict(receipt)
sys.stderr.write("PROBLEMS=%s\n" % problems)
sys.exit(0 if ok else 1)
'''

_PROBE_MARKER_AFTER = r'''
import os
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import windows_side as ws

# The REAL loader and the REAL ARM64 sample on this host.  The receipt
# NAMES them, and the judge re-derives the architecture claims from
# those files, so a probe that named made-up paths would be testing
# something else.
LOADER = ws.find_wine_loader()


def _find_sample():
    """The REAL ARM64 sample, found by walking UP from this file.

    The probe runs against a COPY of the tool in a scratch tree, so
    the copy's own location does not determine the repo root.  The
    sample is found by searching upward for the one path that holds
    it, so the fixture is the REAL file wherever the copy sits.
    """
    here = os.path.dirname(os.path.abspath(ws.__file__))
    for _ in range(6):
        cand = os.path.join(here, ws.SAMPLE_REL, "notepad++.exe")
        if os.path.exists(cand):
            return cand
        here = os.path.dirname(here)
    return None


SAMPLE = _find_sample()


def _make_target_14(marker):
    import tempfile as _tf
    d = _tf.mkdtemp(prefix="g4-winside-target-")
    p = os.path.join(d, "g4_target.txt")
    with open(p, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return p


TARGET = _make_target_14(ws.MARKER)

# The receipt is FINE except that the marker is NOT in the file after
# the run -- the app never received the synthetic keystrokes, so
# there is no behavioural evidence at all.
receipt = {
    "marker": ws.MARKER,
    "host": {"loader_arch": "aarch64", "loader": LOADER},
    "sample": {"machine": "0xaa64", "path": SAMPLE},
    "run": {"launched": True},
    "file": {"path": TARGET, "marker_before": False, "marker_after": False},
    "shot": {"captured": True, "distinct_colours": 4898,
             "non_black_pixels": 1151891},
}
ok, problems = ws.verdict(receipt)
sys.stderr.write("PROBLEMS=%s\n" % problems)
sys.exit(0 if ok else 1)
'''

_PROBE_BLANK = r'''
import os
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import windows_side as ws

# The REAL loader and the REAL ARM64 sample on this host.  The receipt
# NAMES them, and the judge re-derives the architecture claims from
# those files, so a probe that named made-up paths would be testing
# something else.
LOADER = ws.find_wine_loader()


def _find_sample():
    """The REAL ARM64 sample, found by walking UP from this file.

    The probe runs against a COPY of the tool in a scratch tree, so
    the copy's own location does not determine the repo root.  The
    sample is found by searching upward for the one path that holds
    it, so the fixture is the REAL file wherever the copy sits.
    """
    here = os.path.dirname(os.path.abspath(ws.__file__))
    for _ in range(6):
        cand = os.path.join(here, ws.SAMPLE_REL, "notepad++.exe")
        if os.path.exists(cand):
            return cand
        here = os.path.dirname(here)
    return None


SAMPLE = _find_sample()


def _make_target_15(marker):
    import tempfile as _tf
    d = _tf.mkdtemp(prefix="g4-winside-target-")
    p = os.path.join(d, "g4_target.txt")
    with open(p, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return p


TARGET = _make_target_15(ws.MARKER)

# The receipt is FINE except that the screenshot is BLANK: one colour
# and no non-black pixel.  A capture that is one colour is not
# evidence of anything.
receipt = {
    "marker": ws.MARKER,
    "host": {"loader_arch": "aarch64", "loader": LOADER},
    "sample": {"machine": "0xaa64", "path": SAMPLE},
    "run": {"launched": True},
    "file": {"path": TARGET, "marker_before": False, "marker_after": True},
    "shot": {"captured": True, "distinct_colours": 1,
             "non_black_pixels": 0},
}
ok, problems = ws.verdict(receipt)
sys.stderr.write("PROBLEMS=%s\n" % problems)
sys.exit(0 if ok else 1)
'''


_PROBE_MALFORMED = r'''
import os
import struct
import sys
import tempfile

sys.path.insert(0, "__SCRATCH_PATH__")
import windows_side as ws

# The REAL loader and the REAL ARM64 sample on this host.  The receipt
# NAMES them, and the judge re-derives the architecture claims from
# those files, so a probe that named made-up paths would be testing
# something else.
LOADER = ws.find_wine_loader()


def _find_sample():
    """The REAL ARM64 sample, found by walking UP from this file.

    The probe runs against a COPY of the tool in a scratch tree, so
    the copy's own location does not determine the repo root.  The
    sample is found by searching upward for the one path that holds
    it, so the fixture is the REAL file wherever the copy sits.
    """
    here = os.path.dirname(os.path.abspath(ws.__file__))
    for _ in range(6):
        cand = os.path.join(here, ws.SAMPLE_REL, "notepad++.exe")
        if os.path.exists(cand):
            return cand
        here = os.path.dirname(here)
    return None


SAMPLE = _find_sample()


def _make_target_16(marker):
    import tempfile as _tf
    d = _tf.mkdtemp(prefix="g4-winside-target-")
    p = os.path.join(d, "g4_target.txt")
    with open(p, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return p


TARGET = _make_target_16(ws.MARKER)

# A TRUNCATED capture: the header says 1280x900 but the file holds
# only the 100-byte header.  It has NO pixels in it at all.
#
# The defect: the reader must REFUSE it.  If the reader accepts it, it
# will report "1 distinct colour, 0 non-black pixels" -- a BLANK
# CAPTURE for a file that has no pixels -- and the falsification check
# cannot tell that apart from a genuinely blank screen.
FIELDS = ["header_size", "file_version", "pixmap_format", "pixmap_depth",
          "pixmap_width", "pixmap_height", "xoffset", "byte_order",
          "bitmap_unit", "bitmap_bit_order", "bitmap_pad", "bits_per_pixel",
          "bytes_per_line", "visual_class", "red_mask", "green_mask",
          "blue_mask", "bits_per_rgb", "ncolors", "ncolormap",
          "window_width", "window_height", "window_x", "window_y",
          "window_bdrwidth"]
f = dict.fromkeys(FIELDS, 0)
f.update({"header_size": 100, "file_version": 7, "pixmap_format": 2,
          "pixmap_depth": 24, "pixmap_width": 1280, "pixmap_height": 900,
          "byte_order": 0, "bitmap_unit": 32, "bitmap_bit_order": 1,
          "bitmap_pad": 32, "bits_per_pixel": 24, "bytes_per_line": 3840,
          "visual_class": 4, "red_mask": 0xFF0000, "green_mask": 0xFF00,
          "blue_mask": 0xFF, "bits_per_rgb": 8, "ncolors": 0,
          "ncolormap": 256})
raw = struct.pack(">25I", *(f[k] for k in FIELDS))
tmp = tempfile.mkdtemp()
path = os.path.join(tmp, "truncated.xwd")
with open(path, "wb") as fh:
    fh.write(raw)

stats = ws.read_capture(path)
sys.stderr.write("STATS=%r\n" % (stats,))
# The DEFECT is present when the truncated file was ACCEPTED as a
# capture.  Exit 0 = defect detected.
sys.exit(0 if stats is not None else 1)
'''


#: The snippet the T6 tooth uses.  It leaves a PREVIOUS run's capture
#: at the output path and then takes a capture against a display that
#: is NOT running.
#:
#: THE OBSERVABLE IS THE FILE ON DISK, NOT THE RECEIPT.  That is the
#: point: the "remove the stale file" guard and the "honour xwd's exit
#: code" guard BOTH make the receipt refuse a failed capture, so a
#: probe that watches the RECEIPT cannot tell which guard is
#: load-bearing -- the two MASK one another.  Two evidence checks on
#: one gap must not be nested.
#:
#: The stale file's observable is different and is its own: after a
#: failed capture, the previous run's file must not still be sitting
#: at the output path, or a LATER reader could mistake it for a fresh
#: capture.
#:
#: Exit 0 = defect detected (the stale file SURVIVED); exit 1 = no
#: defect (the stale file is gone).
_PROBE_STALE = r'''
import os, struct, sys, tempfile
sys.path.insert(0, "__SCRATCH_PATH__")
import windows_side as ws

# The REAL loader and the REAL ARM64 sample on this host.  The receipt
# NAMES them, and the judge re-derives the architecture claims from
# those files, so a probe that named made-up paths would be testing
# something else.
LOADER = ws.find_wine_loader()


def _find_sample():
    """The REAL ARM64 sample, found by walking UP from this file.

    The probe runs against a COPY of the tool in a scratch tree, so
    the copy's own location does not determine the repo root.  The
    sample is found by searching upward for the one path that holds
    it, so the fixture is the REAL file wherever the copy sits.
    """
    here = os.path.dirname(os.path.abspath(ws.__file__))
    for _ in range(6):
        cand = os.path.join(here, ws.SAMPLE_REL, "notepad++.exe")
        if os.path.exists(cand):
            return cand
        here = os.path.dirname(here)
    return None


SAMPLE = _find_sample()


def _make_target_17(marker):
    import tempfile as _tf
    d = _tf.mkdtemp(prefix="g4-winside-target-")
    p = os.path.join(d, "g4_target.txt")
    with open(p, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return p


TARGET = _make_target_17(ws.MARKER)

FIELDS = ["header_size", "file_version", "pixmap_format", "pixmap_depth",
          "pixmap_width", "pixmap_height", "xoffset", "byte_order",
          "bitmap_unit", "bitmap_bit_order", "bitmap_pad", "bits_per_pixel",
          "bytes_per_line", "visual_class", "red_mask", "green_mask",
          "blue_mask", "bits_per_rgb", "ncolors", "ncolormap",
          "window_width", "window_height", "window_x", "window_y",
          "window_bdrwidth"]
f = dict.fromkeys(FIELDS, 0)
f.update({"header_size": 100, "file_version": 7, "pixmap_format": 2,
          "pixmap_depth": 24, "pixmap_width": 64, "pixmap_height": 64,
          "byte_order": 0, "bitmap_unit": 32, "bitmap_bit_order": 1,
          "bitmap_pad": 32, "bits_per_pixel": 24, "bytes_per_line": 64 * 3,
          "visual_class": 4, "red_mask": 0xFF0000, "green_mask": 0xFF00,
          "blue_mask": 0xFF, "bits_per_rgb": 8, "ncolors": 0,
          "ncolormap": 256})
raw = struct.pack(">25I", *(f[k] for k in FIELDS))
px = b"".join(bytes([x % 256, y % 256, (x + y) % 256])
              for y in range(64) for x in range(64))

tmp = tempfile.mkdtemp()
out = os.path.join(tmp, "shot.xwd")
with open(out, "wb") as fh:
    fh.write(raw + px)

# The display is NOT running: xwd exits 1 and writes NOTHING, so the
# only file at `out` is the PREVIOUS run's.
stats = ws.capture(":91", out)
survived = os.path.exists(out)
sys.stderr.write("STATS=%r SURVIVED=%s\n" % (stats, survived))
sys.exit(0 if survived else 1)
'''


#: The snippet the T7 tooth uses.  It replaces `xwd` with a FAKE one
#: that WRITES A CAPTURE AND THEN FAILS -- so the exit code and the
#: file on disk disagree.  The defect is present when the tool
#: REPORTS that file as a capture.
#:
#: This is a DIFFERENT defect from T6's, and the two teeth must not
#: mask one another:
#:
#:   * T6 -- the stale file from a PREVIOUS run, with `xwd` failing
#:     and writing nothing.  Caught by the "remove the stale file"
#:     guard.
#:   * T7 -- `xwd` itself wrote the file and then failed, so the file
#:     is a PARTIAL write, not a completed capture.  The stale file is
#:     NOT there to be removed, so only the EXIT-CODE guard can catch
#:     it.
#:
#: MEASURED: real `xwd` exits 1 and writes NOTHING when it cannot open
#: the display, so T6's defect is the stale-file one.  The partial
#: write is the other half, and it is the one the exit code is for.
_PROBE_PARTIAL = r'''
import os, struct, sys, tempfile

tmp = tempfile.mkdtemp()

# The capture the fake xwd will write.
FIELDS = ["header_size", "file_version", "pixmap_format", "pixmap_depth",
          "pixmap_width", "pixmap_height", "xoffset", "byte_order",
          "bitmap_unit", "bitmap_bit_order", "bitmap_pad", "bits_per_pixel",
          "bytes_per_line", "visual_class", "red_mask", "green_mask",
          "blue_mask", "bits_per_rgb", "ncolors", "ncolormap",
          "window_width", "window_height", "window_x", "window_y",
          "window_bdrwidth"]
f = dict.fromkeys(FIELDS, 0)
f.update({"header_size": 100, "file_version": 7, "pixmap_format": 2,
          "pixmap_depth": 24, "pixmap_width": 64, "pixmap_height": 64,
          "byte_order": 0, "bitmap_unit": 32, "bitmap_bit_order": 1,
          "bitmap_pad": 32, "bits_per_pixel": 24, "bytes_per_line": 64 * 3,
          "visual_class": 4, "red_mask": 0xFF0000, "green_mask": 0xFF00,
          "blue_mask": 0xFF, "bits_per_rgb": 8, "ncolors": 0,
          "ncolormap": 256})
raw = struct.pack(">25I", *(f[k] for k in FIELDS))
px = b"".join(bytes([x % 256, y % 256, (x + y) % 256])
              for y in range(64) for x in range(64))
with open(os.path.join(tmp, "payload.bin"), "wb") as fh:
    fh.write(raw + px)

# The FAKE xwd: it copies the payload into place and then exits 1.
#
# NOTE (measured while writing this): the first two versions of this
# probe were wrong in ways that had NOTHING to do with the defect:
#
#   * v1 used nested triple-quoted strings spliced with repr(), so the
#     "\n" inside sys.stderr.write became a REAL newline and the
#     snippet did not parse at all ("SyntaxError: unterminated string
#     literal").  A probe that does not parse fails for a reason that
#     is not the defect.
#   * v2 wrote the fake with repr() of a raw string, so the file
#     contained LITERAL "\n" escape sequences -- one long line -- and
#     the shebang was not on its own line, so the OS refused it with
#     "Exec format error".  Worse, the probe then HUNG for 90 s
#     because the tool's subprocess call waited on a program the OS
#     would not start.
#
# The fake is now assembled from a LIST OF LINES, each a plain
# double-quoted string, and the output path is taken as the LAST
# argument -- which is how the tool invokes xwd.
fake_lines = [
    "#!/usr/bin/env python3",
    "import os, sys, shutil",
    "out = sys.argv[-1]",
    "here = os.path.dirname(os.path.abspath(__file__))",
    "shutil.copyfile(os.path.join(here, 'payload.bin'), out)",
    "sys.stderr.write('xwd: simulated failure AFTER writing')",
    "sys.exit(1)",
]
fake = os.path.join(tmp, "xwd")
with open(fake, "w") as fh:
    fh.write("\n".join(fake_lines) + "\n")
os.chmod(fake, 0o755)
os.environ["PATH"] = tmp + os.pathsep + os.environ.get("PATH", "")

sys.path.insert(0, "__SCRATCH_PATH__")
import windows_side as ws

# The REAL loader and the REAL ARM64 sample on this host.  The receipt
# NAMES them, and the judge re-derives the architecture claims from
# those files, so a probe that named made-up paths would be testing
# something else.
LOADER = ws.find_wine_loader()


def _find_sample():
    """The REAL ARM64 sample, found by walking UP from this file.

    The probe runs against a COPY of the tool in a scratch tree, so
    the copy's own location does not determine the repo root.  The
    sample is found by searching upward for the one path that holds
    it, so the fixture is the REAL file wherever the copy sits.
    """
    here = os.path.dirname(os.path.abspath(ws.__file__))
    for _ in range(6):
        cand = os.path.join(here, ws.SAMPLE_REL, "notepad++.exe")
        if os.path.exists(cand):
            return cand
        here = os.path.dirname(here)
    return None


SAMPLE = _find_sample()


def _make_target_18(marker):
    import tempfile as _tf
    d = _tf.mkdtemp(prefix="g4-winside-target-")
    p = os.path.join(d, "g4_target.txt")
    with open(p, "w") as fh:
        fh.write("DIVA is not the target here.\n" + marker + "\n")
    return p


TARGET = _make_target_18(ws.MARKER)

out = os.path.join(tmp, "shot.xwd")
stats = ws.capture(":91", out)
sys.stderr.write("STATS=%r\n" % (stats,))
sys.exit(0 if stats is not None else 1)
'''


def check_teeth():
    """The teeth.  Each mutation is caught; each control passes."""
    fired = []
    src = _read("windows_side.py")

    def probe(mods, snippet):
        return _run_in(mods, snippet)

    # --- T1: the "the loader is a NATIVE aarch64 one" half is
    #         removed ----------------------------------------------
    #
    # The installed wine64 on this host is the amd64 build, so a
    # loader that is not aarch64 would let an x86-64 Windows binary be
    # analysed and reported as an ARM64 one -- or would let an
    # emulated loader stand in for a native one.  Without this half
    # the receipt says nothing about WHICH machine the loader was.
    t1_old = """    if host.get("loader_arch") != "aarch64":
        problems.append("the wine loader is not a NATIVE aarch64 one "
                        "(machine %r)" % host.get("loader_arch"))"""
    t1_new = """    if False:
        problems.append("the wine loader is not a NATIVE aarch64 one "
                        "(machine %r)" % host.get("loader_arch"))"""
    if t1_old not in src:
        return False, "the T1 mutation target is not in the source"
    t1_mod = src.replace(t1_old, t1_new)

    rc, out = probe({}, _PROBE_LOADER)
    if rc == 2:
        return False, "the T1 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T1 CONTROL FAILED: the unmutated verdict "
                       "accepted a non-aarch64 loader:\n%s" % out[-500:])
    rc, out = probe({"windows_side": t1_mod}, _PROBE_LOADER)
    if rc == 2:
        return False, "T1's mutation was NOT applied"
    if rc != 0:
        return False, ("T1 did NOT fire: with the native-loader half "
                       "removed, a non-aarch64 loader was accepted:\n%s"
                       % out[-500:])
    fired.append("T1 (the loader is a native aarch64 one)")

    # --- T2: the "the marker was NOT there before" half is removed --
    #
    # Without this half a run that finds the marker already in the
    # file -- a stale file, a previous run's leftover -- is accepted
    # as evidence of THIS run.  That is the classic stale-artifact
    # false positive.
    t2_old = """    if info.get("marker_before"):
        problems.append("the marker was ALREADY in the file before the "
                        "run, so the marker on disk is not evidence of "
                        "THIS run")"""
    t2_new = """    if False:
        problems.append("the marker was ALREADY in the file before the "
                        "run, so the marker on disk is not evidence of "
                        "THIS run")"""
    if t2_old not in src:
        return False, "the T2 mutation target is not in the source"
    t2_mod = src.replace(t2_old, t2_new)

    rc, out = probe({}, _PROBE_MARKER_BEFORE)
    if rc == 2:
        return False, "the T2 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T2 CONTROL FAILED: the unmutated verdict "
                       "accepted a receipt whose marker was already in "
                       "the file before the run:\n%s" % out[-500:])
    rc, out = probe({"windows_side": t2_mod}, _PROBE_MARKER_BEFORE)
    if rc == 2:
        return False, "T2's mutation was NOT applied"
    if rc != 0:
        return False, ("T2 did NOT fire: with the before-state half "
                       "removed, a stale marker was accepted:\n%s"
                       % out[-500:])
    fired.append("T2 (the marker was not there before)")

    # --- T3: the "the marker IS in the file after" half is removed --
    #
    # This is the BEHAVIOURAL half, the primary evidence.  Without it
    # a run in which the app never received the keystrokes -- a dead
    # app, a window that never focused -- is accepted, and the
    # receipt claims a dynamic analysis that did not happen.
    t3_old = """    if not info.get("marker_after"):
        problems.append("the typed marker is NOT in the file on disk: "
                        "the app did not receive the synthetic keystrokes")"""
    t3_new = """    if False:
        problems.append("the typed marker is NOT in the file on disk: "
                        "the app did not receive the synthetic keystrokes")"""
    if t3_old not in src:
        return False, "the T3 mutation target is not in the source"
    t3_mod = src.replace(t3_old, t3_new)

    rc, out = probe({}, _PROBE_MARKER_AFTER)
    if rc == 2:
        return False, "the T3 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T3 CONTROL FAILED: the unmutated verdict "
                       "accepted a receipt with no marker on disk:\n%s"
                       % out[-500:])
    rc, out = probe({"windows_side": t3_mod}, _PROBE_MARKER_AFTER)
    if rc == 2:
        return False, "T3's mutation was NOT applied"
    if rc != 0:
        return False, ("T3 did NOT fire: with the behavioural half "
                       "removed, a run with no marker on disk was "
                       "accepted:\n%s" % out[-500:])
    fired.append("T3 (the marker is in the file after)")

    # --- T4: the "the screenshot is not blank" half is removed ------
    #
    # MEASURED 2026-12-14: a round-4 capture was SOLID BLACK and a
    # wrong decoder turned it into a plausible-looking photograph.  A
    # capture that is one colour is not evidence of anything, so the
    # falsification check has to be load-bearing -- not a note.
    t4_old = """    elif shot.get("distinct_colours", 0) < MIN_DISTINCT_COLOURS:"""
    t4_new = """    elif False:"""
    if t4_old not in src:
        return False, "the T4 mutation target is not in the source"
    t4_mod = src.replace(t4_old, t4_new)

    rc, out = probe({}, _PROBE_BLANK)
    if rc == 2:
        return False, "the T4 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T4 CONTROL FAILED: the unmutated verdict "
                       "accepted a blank screenshot:\n%s" % out[-500:])
    rc, out = probe({"windows_side": t4_mod}, _PROBE_BLANK)
    if rc == 2:
        return False, "T4's mutation was NOT applied"
    if rc != 0:
        return False, ("T4 did NOT fire: with the blank-screenshot half "
                       "removed, a one-colour capture was accepted:\n%s"
                       % out[-500:])
    fired.append("T4 (the screenshot is not blank)")

    # --- T5: the "a truncated capture is refused" half is removed ---
    #
    # MEASURED 2026-12-14: the first version of the XWD reader
    # accepted a TRUNCATED file as a capture and reported it as "1
    # distinct colour, 0 non-black pixels" -- a BLANK CAPTURE for a
    # file with no pixels in it.  A truncated file and a genuinely
    # blank screen then looked the same.
    #
    # The mutation removes the "the pixel data must fit in the file"
    # check, which is the one that makes a truncated file a truncated
    # file rather than a blank screen.
    t5_old = """    end = colour_table + bpl * h["pixmap_height"]
    if end > len(data):
        raise CaptureError("the XWD pixel data ends at %d, past the %d "
                           "byte file -- the capture is TRUNCATED"
                           % (end, len(data)))"""
    t5_new = """    end = colour_table + bpl * h["pixmap_height"]
    if False:
        raise CaptureError("the XWD pixel data ends at %d, past the %d "
                           "byte file -- the capture is TRUNCATED"
                           % (end, len(data)))"""
    if t5_old not in src:
        return False, "the T5 mutation target is not in the source"
    t5_mod = src.replace(t5_old, t5_new)

    rc, out = probe({}, _PROBE_MALFORMED)
    if rc == 2:
        return False, "the T5 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T5 CONTROL FAILED: the unmutated reader "
                       "accepted a truncated capture:\n%s" % out[-500:])
    rc, out = probe({"windows_side": t5_mod}, _PROBE_MALFORMED)
    if rc == 2:
        return False, "T5's mutation was NOT applied"
    if rc != 0:
        return False, ("T5 did NOT fire: with the truncation check "
                       "removed, a truncated capture was accepted:\n%s"
                       % out[-500:])
    fired.append("T5 (a truncated capture is refused)")

    # --- T6: the "the stale file is removed" half is removed --------
    #
    # MEASURED 2026-12-14: `capture()` read whatever file happened to
    # be at the output path.  Real `xwd` exits 1 and writes NOTHING
    # when it cannot open the display, so the PREVIOUS run's capture
    # survives and the receipt says "captured: True" with the
    # previous run's pixels.  MEASURED: 4096 distinct colours
    # reported for a capture that never happened.
    #
    # This tooth removes the "remove the stale file" guard.  It must
    # be SEPARATE from T7: T7's defect is a PARTIAL write, which the
    # stale-file guard cannot catch, and if both teeth removed both
    # guards then neither would show which guard is load-bearing.
    t6_old = """    # The stale capture must go FIRST: a file left by a previous run
    # is not this run's evidence, and reading it is worse than
    # reporting no capture at all.
    try:
        os.unlink(out_path)
    except OSError:
        pass
"""
    t6_new = """    # The stale capture must go FIRST: a file left by a previous run
    # is not this run's evidence, and reading it is worse than
    # reporting no capture at all.
    if False:
        try:
            os.unlink(out_path)
        except OSError:
            pass
"""
    if t6_old not in src:
        return False, "the T6 mutation target is not in the source"
    t6_mod = src.replace(t6_old, t6_new)

    rc, out = probe({}, _PROBE_STALE)
    if rc == 2:
        return False, "the T6 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T6 CONTROL FAILED: the unmutated tool "
                       "left the PREVIOUS run's capture in place after a "
                       "failed capture:\n%s" % out[-500:])
    rc, out = probe({"windows_side": t6_mod}, _PROBE_STALE)
    if rc == 2:
        return False, "T6's mutation was NOT applied"
    if rc != 0:
        return False, ("T6 did NOT fire: with the stale-file guard "
                       "removed, the PREVIOUS run's capture SURVIVED a "
                       "failed capture:\n%s" % out[-500:])
    fired.append("T6 (a failed capture leaves no stale file behind)")

    # --- T7: the "xwd's exit code is honoured" half is removed -----
    #
    # This is the OTHER half of the same defect, and it is a
    # DIFFERENT one.  MEASURED: real `xwd` writes nothing when it
    # fails to open the display, so T6's case is the stale file.  But
    # a capture tool that exits non-zero is a FAILED capture even if
    # it left a file behind -- a PARTIAL write is not a capture.  The
    # probe here uses a FAKE `xwd` that writes a valid capture and
    # THEN exits 1, so the file on disk and the exit code disagree and
    # only the exit-code guard can catch it.
    t7_old = """    if r.returncode != 0:
        # `xwd` failed.  Whatever is at out_path now was not produced
        # by a COMPLETED capture, so it is not this run's evidence.
        return None
"""
    t7_new = """    if False:
        # `xwd` failed.  Whatever is at out_path now was not produced
        # by a COMPLETED capture, so it is not this run's evidence.
        return None
"""
    if t7_old not in src:
        return False, "the T7 mutation target is not in the source"
    t7_mod = src.replace(t7_old, t7_new)

    rc, out = probe({}, _PROBE_PARTIAL)
    if rc == 2:
        return False, "the T7 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T7 CONTROL FAILED: the unmutated tool "
                       "reported a capture whose tool exited non-zero:\n%s"
                       % out[-500:])
    rc, out = probe({"windows_side": t7_mod}, _PROBE_PARTIAL)
    if rc == 2:
        return False, "T7's mutation was NOT applied"
    if rc != 0:
        return False, ("T7 did NOT fire: with the exit-code guard "
                       "removed, a capture whose tool exited non-zero "
                       "was reported:\n%s" % out[-500:])
    fired.append("T7 (a failed capture tool is not a capture)")

    # --- T8: the "a section that is not a dict is neutralised" half
    #         is removed --------------------------------------------
    #
    # MEASURED 2026-12-14: `receipt.get("shot") or {}` handed a LIST
    # straight to `shot.get(...)`, so a receipt whose `shot` section
    # was a list raised `AttributeError: 'list' object has no
    # attribute 'get'` -- a TRACEBACK where a verdict was owed.
    #
    # This tooth removes the SECTION guard.  It must be SEPARATE from
    # T9 and T10: T9's defect is a false ACCEPTANCE and T10's is a
    # crash in the count comparison, and they are caught by DIFFERENT
    # guards.  If one mutation removed all three guards, no tooth
    # could show which guard was load-bearing.
    t8_old = """        if not isinstance(value, dict):
            problems.append("the %r section of the receipt is not a dict "
                            "(it is a %s) -- the receipt is MALFORMED"
                            % (name, type(value).__name__))
            out[name] = {}
            continue
"""
    t8_new = """        if False:
            problems.append("the %r section of the receipt is not a dict "
                            "(it is a %s) -- the receipt is MALFORMED"
                            % (name, type(value).__name__))
            out[name] = {}
            continue
"""
    if t8_old not in src:
        return False, "the T8 mutation target is not in the source"
    t8_mod = src.replace(t8_old, t8_new)

    rc, out = probe({}, _PROBE_BAD_SECTION)
    if rc == 2:
        return False, "the T8 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T8 CONTROL FAILED: the unmutated judge did "
                       "not return a verdict for a receipt whose `shot` "
                       "section was a list:\n%s" % out[-500:])
    rc, out = probe({"windows_side": t8_mod}, _PROBE_BAD_SECTION)
    if rc == 2:
        return False, "T8's mutation was NOT applied"
    if rc != 0:
        return False, ("T8 did NOT fire: with the section guard removed, "
                       "a receipt with a list `shot` section CRASHED the "
                       "judge instead of judging it:\n%s" % out[-500:])
    fired.append("T8 (a receipt section that is not a dict is neutralised)")

    # --- T9: the "a boolean field that is not a boolean is
    #         neutralised" half is removed --------------------------
    #
    # MEASURED 2026-12-14: `captured: "no"` returned ok=True with ZERO
    # problems.  A non-empty string is TRUTHY, so a receipt saying the
    # capture FAILED was read as one saying it SUCCEEDED.  That is the
    # worst kind of malformed input: it does not crash, it produces a
    # WRONG ANSWER.
    t9_old = """        if field in sec and not isinstance(value, bool):
            problems.append("the %r field of the %r section is not a "
                            "boolean (it is a %s) -- the receipt is "
                            "MALFORMED" % (field, section,
                                           type(value).__name__))
            sec[field] = False
"""
    t9_new = """        if False:
            problems.append("the %r field of the %r section is not a "
                            "boolean (it is a %s) -- the receipt is "
                            "MALFORMED" % (field, section,
                                           type(value).__name__))
            sec[field] = False
"""
    if t9_old not in src:
        return False, "the T9 mutation target is not in the source"
    t9_mod = src.replace(t9_old, t9_new)

    rc, out = probe({}, _PROBE_BAD_FLAG)
    if rc == 2:
        return False, "the T9 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T9 CONTROL FAILED: the unmutated judge "
                       "accepted a receipt whose `captured` was the "
                       "string 'no':\n%s" % out[-500:])
    rc, out = probe({"windows_side": t9_mod}, _PROBE_BAD_FLAG)
    if rc == 2:
        return False, "T9's mutation was NOT applied"
    if rc != 0:
        return False, ("T9 did NOT fire: with the flag guard removed, a "
                       "receipt saying the capture FAILED was ACCEPTED "
                       "as a success:\n%s" % out[-500:])
    fired.append("T9 (a non-boolean flag is not a truthy success)")

    # --- T10: the "a colour count that is not a number is
    #          neutralised" half is removed -------------------------
    #
    # MEASURED 2026-12-14: `distinct_colours: None` raised
    # `TypeError: '<' not supported between instances of 'NoneType' and
    # 'int'` -- a TRACEBACK where a verdict was owed.
    t10_old = """        if isinstance(value, bool) or not isinstance(value, int):
            problems.append("the 'distinct_colours' field of the receipt "
                            "is not a number (it is a %s) -- the receipt "
                            "is MALFORMED" % type(value).__name__)
            shot["distinct_colours"] = 0
"""
    t10_new = """        if False:
            problems.append("the 'distinct_colours' field of the receipt "
                            "is not a number (it is a %s) -- the receipt "
                            "is MALFORMED" % type(value).__name__)
            shot["distinct_colours"] = 0
"""
    if t10_old not in src:
        return False, "the T10 mutation target is not in the source"
    t10_mod = src.replace(t10_old, t10_new)

    rc, out = probe({}, _PROBE_BAD_COUNT)
    if rc == 2:
        return False, "the T10 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T10 CONTROL FAILED: the unmutated judge did "
                       "not return a verdict for a receipt whose "
                       "`distinct_colours` was None:\n%s" % out[-500:])
    rc, out = probe({"windows_side": t10_mod}, _PROBE_BAD_COUNT)
    if rc == 2:
        return False, "T10's mutation was NOT applied"
    if rc != 0:
        return False, ("T10 did NOT fire: with the count guard removed, a "
                       "receipt with `distinct_colours: None` CRASHED "
                       "the judge instead of judging it:\n%s" % out[-500:])
    fired.append("T10 (a colour count that is not a number is neutralised)")

    # --- T11: the "the loader's architecture is RE-DERIVED from the
    #          loader the receipt names" half is removed ------------
    #
    # MEASURED 2026-12-14: the judge read `host.loader_arch` and
    # nothing else, so a receipt claiming "aarch64" while naming an
    # x86-64 ELF was ACCEPTED with ZERO problems.  The gap asks for
    # analysis under a NATIVE loader, so this claim is the load-bearing
    # one, and a receipt that merely ASSERTS it is not evidence.
    t11_old = """    loader = host.get("loader")
    if not loader:
        problems.append("the receipt names no wine loader, so the claim "
                        "that it was a NATIVE aarch64 one cannot be "
                        "checked")
        return
    actual = _elf_arch(loader)
    if actual != "aarch64":
        problems.append("the wine loader named in the receipt is NOT a "
                        "native aarch64 one: %r is %r"
                        % (loader, actual))
"""
    t11_new = """    loader = host.get("loader")
    if not loader:
        return
"""
    if t11_old not in src:
        return False, "the T11 mutation target is not in the source"
    t11_mod = src.replace(t11_old, t11_new)

    rc, out = probe({}, _PROBE_WRONG_ARCH_LOADER)
    if rc == 2:
        return False, "the T11 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T11 CONTROL FAILED: the unmutated judge "
                       "accepted a receipt claiming aarch64 over an "
                       "x86-64 loader:\n%s" % out[-500:])
    rc, out = probe({"windows_side": t11_mod}, _PROBE_WRONG_ARCH_LOADER)
    if rc == 2:
        return False, "T11's mutation was NOT applied"
    if rc != 0:
        return False, ("T11 did NOT fire: with the loader re-derivation "
                       "removed, a receipt claiming aarch64 over an "
                       "x86-64 loader was ACCEPTED:\n%s" % out[-500:])
    fired.append("T11 (the loader's architecture is re-derived from the file)")

    # --- T12: the "the sample's machine is RE-DERIVED from the file
    #          the receipt names" half is removed --------------------
    #
    # The same reasoning as T11, on the OTHER claim.  It must be a
    # SEPARATE tooth: T11's guard re-derives the loader and T12's guard
    # re-derives the sample, and if one mutation removed both, neither
    # tooth could show which guard was load-bearing.
    t12_old = """    path = sample.get("path")
    if not path:
        problems.append("the receipt names no sample file, so the claim "
                        "that it was an ARM64 PE cannot be checked")
        return
    actual = _pe_machine(path)
    if actual != "0xaa64":
        problems.append("the sample named in the receipt is NOT an ARM64 "
                        "PE: %r is %r" % (path, actual))
"""
    t12_new = """    path = sample.get("path")
    if not path:
        return
"""
    if t12_old not in src:
        return False, "the T12 mutation target is not in the source"
    t12_mod = src.replace(t12_old, t12_new)

    rc, out = probe({}, _PROBE_WRONG_ARCH_SAMPLE)
    if rc == 2:
        return False, "the T12 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T12 CONTROL FAILED: the unmutated judge "
                       "accepted a receipt claiming 0xaa64 over an "
                       "x86-64 PE:\n%s" % out[-500:])
    rc, out = probe({"windows_side": t12_mod}, _PROBE_WRONG_ARCH_SAMPLE)
    if rc == 2:
        return False, "T12's mutation was NOT applied"
    if rc != 0:
        return False, ("T12 did NOT fire: with the sample re-derivation "
                       "removed, a receipt claiming 0xaa64 over an "
                       "x86-64 PE was ACCEPTED:\n%s" % out[-500:])
    fired.append("T12 (the sample's machine is re-derived from the file)")

    # --- T13: the "the marker claim is RE-DERIVED from the file the
    #          receipt names" half is removed -----------------------
    #
    # MEASURED 2026-12-14: the receipt said `marker_after: True` while
    # the file it named did NOT contain the marker, and the judge
    # ACCEPTED it with ZERO problems.  This is the BEHAVIOURAL claim
    # -- the whole gap is about whether the app received the synthetic
    # keystrokes -- so it is the one a reader is most likely to trust,
    # because it is the one the tool itself writes.
    t13_old = """    path = info.get("path")
    if not path:
        problems.append("the receipt names no target file, so the claim "
                        "that the marker was typed into it cannot be "
                        "checked")
        return
    marker = receipt.get("marker")
    if not isinstance(marker, str):
        problems.append("the receipt's marker is not a string (it is a "
                        "%s), so the claim that the marker was typed into "
                        "the file cannot be checked"
                        % type(marker).__name__)
        return
    if not marker:
        problems.append("the receipt names no marker, so the claim that "
                        "the marker was typed into the file cannot be "
                        "checked")
        return
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        problems.append("the target file named in the receipt could not "
                        "be read (%s), so the claim that the marker was "
                        "typed into it cannot be checked" % exc)
        return
    if marker.encode("utf-8", "replace") not in data:
        problems.append("the marker is NOT in the file on disk: %r is "
                        "not in %r -- the receipt's claim that the app "
                        "received the synthetic keystrokes is FALSE"
                        % (marker, path))
"""
    t13_new = """    path = info.get("path")
    if not path:
        return
    marker = receipt.get("marker")
    if not marker:
        return
"""
    if t13_old not in src:
        return False, "the T13 mutation target is not in the source"
    t13_mod = src.replace(t13_old, t13_new)

    rc, out = probe({}, _PROBE_UNFALSIFIABLE_MARKER)
    if rc == 2:
        return False, "the T13 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T13 CONTROL FAILED: the unmutated judge "
                       "accepted a receipt claiming the marker was typed "
                       "over a file without it:\n%s" % out[-500:])
    rc, out = probe({"windows_side": t13_mod}, _PROBE_UNFALSIFIABLE_MARKER)
    if rc == 2:
        return False, "T13's mutation was NOT applied"
    if rc != 0:
        return False, ("T13 did NOT fire: with the marker re-derivation "
                       "removed, a receipt claiming the marker was typed "
                       "over a file WITHOUT it was ACCEPTED:\n%s"
                       % out[-500:])
    fired.append("T13 (the marker claim is re-derived from the file)")

    # --- T14: the "a path field that is not a path is neutralised"
    #          half is removed ----------------------------------------
    #
    # The re-derivation guards added on 2026-12-14 OPEN the values the
    # receipt names, which made the receipt's path fields a new attack
    # surface.  MEASURED: a receipt whose `host.loader` was a LIST
    # raised `TypeError: expected str, bytes or os.PathLike object, not
    # list` -- a TRACEBACK where a verdict was owed.
    #
    # This tooth removes the PATH-TYPE guard.  It must be SEPARATE from
    # T15: T15's defect is a FALSE ACCEPTANCE (the judge READ an open
    # file descriptor) and this one's is a CRASH, and they are caught
    # by DIFFERENT guards.  If one mutation removed both guards, no
    # tooth could show which guard was load-bearing.
    t14_old = """        problems.append("the %r field of the %r section is not a path "
                        "(it is a %s) -- the receipt is MALFORMED"
                        % (field, section, type(value).__name__))
        sec[field] = None
"""
    t14_new = """        pass
"""
    if t14_old not in src:
        return False, "the T14 mutation target is not in the source"
    t14_mod = src.replace(t14_old, t14_new)

    rc, out = probe({}, _PROBE_UNTYPED_PATH)
    if rc == 2:
        return False, "the T14 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T14 CONTROL FAILED: the unmutated judge did "
                       "not return a verdict for a receipt whose loader "
                       "was a list:\n%s" % out[-500:])
    rc, out = probe({"windows_side": t14_mod}, _PROBE_UNTYPED_PATH)
    if rc == 2:
        return False, "T14's mutation was NOT applied"
    if rc != 0:
        return False, ("T14 did NOT fire: with the path-type guard "
                       "removed, a receipt naming a list where a path "
                       "belongs CRASHED the judge instead of judging it:\n%s"
                       % out[-500:])
    fired.append("T14 (a path field that is not a path is neutralised)")

    # --- T15: the "a path field that is a NUMBER is refused" half is
    #          removed ----------------------------------------------
    #
    # MEASURED 2026-12-14: a receipt whose `file.path` was the integer
    # 3 was ACCEPTED with ZERO problems.  `open(3)` is not an error --
    # it READS an open FILE DESCRIPTOR.  So the receipt named no file
    # at all, it named whatever the process happened to have open, and
    # the judge read it as if it were the operator's evidence.
    #
    # This is a FALSE ACCEPTANCE, which is worse than a crash, because
    # it does not announce itself.
    t15_old = """        problems.append("the %r field of the %r section is the NUMBER "
                        "%r, which names an open FILE DESCRIPTOR and not "
                        "a file -- the receipt is MALFORMED"
                        % (field, section, value))
        sec[field] = None
"""
    t15_new = """        pass
"""
    if t15_old not in src:
        return False, "the T15 mutation target is not in the source"
    t15_mod = src.replace(t15_old, t15_new)

    rc, out = probe({}, _PROBE_DESCRIPTOR_PATH)
    if rc == 2:
        return False, "the T15 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T15 CONTROL FAILED: the unmutated judge "
                       "accepted a receipt naming an open file descriptor "
                       "where a path belongs:\n%s" % out[-500:])
    rc, out = probe({"windows_side": t15_mod}, _PROBE_DESCRIPTOR_PATH)
    if rc == 2:
        return False, "T15's mutation was NOT applied"
    if rc != 0:
        return False, ("T15 did NOT fire: with the descriptor guard "
                       "removed, the judge READ an open file descriptor "
                       "the receipt never named and ACCEPTED the "
                       "receipt:\n%s" % out[-500:])
    fired.append("T15 (a path field that is a NUMBER is not a descriptor)")

    # --- T16: the "the marker must be a STRING" half is removed -----
    #
    # The marker is the value the judge SEARCHES FOR in the file, so
    # `marker not in text` raises `TypeError` when the marker is not a
    # string.  MEASURED 2026-12-14: a receipt whose `marker` was the
    # integer 5 raised `TypeError: 'in <string>' requires string as
    # left operand, not int`.
    #
    # It needs its own tooth because it is a THIRD defect: T14's is a
    # non-path VALUE, T15's is a NUMBER, and this one's is a non-string
    # MARKER -- and it lives in the marker guard, not in the sanitiser.
    t16_old = """    if not isinstance(marker, str):
        problems.append("the receipt's marker is not a string (it is a "
                        "%s), so the claim that the marker was typed into "
                        "the file cannot be checked"
                        % type(marker).__name__)
        return
"""
    t16_new = ""
    if t16_old not in src:
        return False, "the T16 mutation target is not in the source"
    t16_mod = src.replace(t16_old, t16_new)

    rc, out = probe({}, _PROBE_UNTYPED_MARKER)
    if rc == 2:
        return False, "the T16 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T16 CONTROL FAILED: the unmutated judge did "
                       "not return a verdict for a receipt whose marker "
                       "was the integer 5:\n%s" % out[-500:])
    rc, out = probe({"windows_side": t16_mod}, _PROBE_UNTYPED_MARKER)
    if rc == 2:
        return False, "T16's mutation was NOT applied"
    if rc != 0:
        return False, ("T16 did NOT fire: with the marker-type guard "
                       "removed, a receipt naming the integer 5 as the "
                       "marker CRASHED the judge instead of judging "
                       "it:\n%s" % out[-500:])
    fired.append("T16 (the marker the receipt names must be a string)")

    # --- T17: the "the target file is read as BYTES" half is removed -
    #
    # MEASURED 2026-12-14: the marker guard read the target file as
    # TEXT, so a receipt naming a BINARY file raised
    # `UnicodeDecodeError: 'utf-8' codec can't decode byte 0xff`.
    # The file the operator's app wrote is text today, but the receipt
    # names it and the judge must not crash on what it finds.
    t17_old = """        with open(path, "rb") as fh:
            data = fh.read()
"""
    t17_new = """        with open(path, "r") as fh:
            text = fh.read()
        data = text.encode("utf-8", "replace")
"""
    if t17_old not in src:
        return False, "the T17 mutation target is not in the source"
    t17_mod = src.replace(t17_old, t17_new)

    rc, out = probe({}, _PROBE_BINARY_TARGET)
    if rc == 2:
        return False, "the T17 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T17 CONTROL FAILED: the unmutated judge did "
                       "not return a verdict for a receipt naming a BINARY "
                       "target file:\n%s" % out[-500:])
    rc, out = probe({"windows_side": t17_mod}, _PROBE_BINARY_TARGET)
    if rc == 2:
        return False, "T17's mutation was NOT applied"
    if rc != 0:
        return False, ("T17 did NOT fire: with the bytes read removed, a "
                       "receipt naming a BINARY target file CRASHED the "
                       "judge instead of judging it:\n%s" % out[-500:])
    fired.append("T17 (the target file is read as bytes, not as text)")

    return True, ("all %d teeth fired: %s" % (len(fired), fired))
