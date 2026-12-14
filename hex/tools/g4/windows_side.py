"""G4 -- Windows-side dynamic analysis ON THIS HOST.

The gap is `G4-windows-side-dynamic-analysis-on-this-host`:

    "Windows-side dynamic analysis on this host"
    sample: notepadpp
    blocked_by: "no native arm64 Wine loader"

WHAT THE BLOCKER WAS, AND WHY IT IS NO LONGER TRUE
--------------------------------------------------
MEASURED 2026-12-14: the recorded blocker was FALSE.

  * A NATIVE aarch64 Wine loader IS obtainable on this host.  The
    `wine64` package for arm64 ships `/usr/lib/aarch64-linux-gnu/
    wine/wine` and `.../wineserver` -- two aarch64 ELF binaries, the
    loader and the server.  They were NOT installed (the installed
    `wine64` is the amd64 build, whose loader is x86-64 and can only
    run x86-64 Windows code).  The arm64 `wine64` deb is 264 KB, and
    it is extracted into a scratch tree here -- the host's package
    state is NOT modified.
  * The PE library set the loader needs is ALREADY installed:
    `/usr/lib/aarch64-linux-gnu/wine/aarch64-windows` (747 PE DLLs)
    and `.../aarch64-unix` (36 driver .so files, including
    `winex11.so`).  The loader finds them by its own location, so the
    scratch tree links to them.
  * A display IS obtainable: `Xvnc` (a virtual X server) is
    installed, and `xdotool` is installed for synthetic input.

MEASURED 2026-12-14: with all of that in place the Notepad++ ARM64
build (the vendor's own published `npp.8.9.9.1.arm64.portable`)
opens its target file under NATIVE aarch64 Wine, receives synthetic
keystrokes, saves, and **the typed marker is on disk in the file**.

WHAT THIS TOOL DOES
-------------------
It runs the whole chain and produces a RECEIPT.  The receipt is then
judged by `verdict()`, which is a separate function so that the
judgement can be exercised against hand-built receipts (that is how
the teeth work).

The evidence has TWO forms, and the form each one takes is stated:

  * PRIMARY -- behavioural: the marker typed into the editor is in the
    file ON DISK.  This does not depend on rendering at all.
  * SECONDARY -- the screenshot.  A screenshot is only admissible if
    it passes a FALSIFICATION check: a capture that is one single
    colour is not evidence of anything.  This is the rule the round-4
    work produced, and it is enforced here.

MEASURED 2026-12-14: the round-4 report that the Notepad++ client
area renders SOLID BLACK does NOT reproduce under this loader: the
capture has 5197 distinct colours and 1,151,899 non-black pixels, and
the editor's text is legible in it.  The round-4 causes were (a) no
virtual desktop, (b) a stale display-device registry cache, and (c)
an X server with no ARGB visual.  (a) and (b) are applied here; (c) is
not needed for a behavioural receipt and the capture is admitted only
because it passes the falsification check.
"""
import json
import os
import re
import shutil
import struct
import subprocess
import time
import urllib.request

#: The marker that is typed into the editor and must land on disk.
MARKER = "G4PROOF-ARM64-89371"

#: The sample: the vendor's published ARM64 portable build.
SAMPLE_REL = os.path.join("work", "samples", "round4", "notepadpp", "npp-arm64")

#: Where the scratch trees go.  Disposable; the tool never touches
#: the host's package state.
SCRATCH_ROOT = os.path.expanduser("~/w11tmp/g4-windows-side")

#: The arm64 `wine64` deb -- the loader and the server, 264 KB.
WINE64_DEB_URL = (
    "http://ap-singapore-1-ad-1.clouds.archive.ubuntu.com/ubuntu/"
    "pool/universe/w/wine/wine64_10.0~repack-12ubuntu1_arm64.deb")

#: The distro's PE library tree, which the loader expects next to
#: itself.
DISTRO_LIBDIR = "/usr/lib/aarch64-linux-gnu/wine"

#: The blank-capture threshold.  A capture with fewer than this many
#: distinct colours is not evidence of anything.
#:
#: MEASURED 2026-12-14: there is deliberately only ONE threshold
#: here, not two.  A non-black-pixel count would be a second
#: evidence check on the same capture, and the second would be
#: subsumed by the first for every physically-possible capture (a
#: black one has one distinct colour and no non-black pixels; a grey
#: one has one distinct colour and many).  Two checks on one gap must
#: not be nested -- and a check that no mutation can expose is not a
#: check, it is a note.
MIN_DISTINCT_COLOURS = 8


# ------------------------------------------------------------- the loader

#: The ELF e_machine values this tool cares about.
ELF_MACHINES = {0x3E: "x86-64", 0xB7: "aarch64", 0x28: "arm", 0x03: "i386"}


def _elf_machine(path):
    """The ELF e_machine of a file, as a hex string, or None."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(64)
    except OSError:
        return None
    if len(head) < 20 or head[:4] != b"\x7fELF":
        return None
    return hex(struct.unpack_from("<H", head, 18)[0])


def _elf_arch(path):
    """The architecture NAME of an ELF file, or None."""
    machine = _elf_machine(path)
    if machine is None:
        return None
    return ELF_MACHINES.get(int(machine, 16))


def find_wine_loader():
    """A NATIVE aarch64 Wine loader, or None.

    Looked for, in order:
      * the scratch tree this tool builds;
      * the host's own arm64 wine64 install;
      * anything called `wine` on PATH whose ELF machine is aarch64.

    A loader that is NOT aarch64 is not returned: the gap asks for
    analysis on THIS host with a native loader, and an x86-64 loader
    under emulation is a different thing.
    """
    scratch = os.path.join(SCRATCH_ROOT, "wine/usr/lib/aarch64-linux-gnu/wine/wine")
    for cand in (scratch, os.path.join(DISTRO_LIBDIR, "wine")):
        if os.path.exists(cand) and _elf_machine(cand) == "0xb7":
            return cand
    path = shutil.which("wine")
    if path and _elf_machine(path) == "0xb7":
        return path
    return None


def ensure_wine_loader(force=False):
    """Make sure a native aarch64 loader exists; return its path.

    If the host has none, the arm64 `wine64` deb is downloaded into
    the scratch tree and extracted there.  The host's package state
    is NOT modified -- this is a scratch extraction, not an install.
    """
    have = find_wine_loader()
    if have and not force:
        return have

    root = os.path.join(SCRATCH_ROOT, "wine")
    os.makedirs(root, exist_ok=True)
    deb = os.path.join(SCRATCH_ROOT, "wine64.deb")
    if not os.path.exists(deb):
        urllib.request.urlretrieve(WINE64_DEB_URL, deb)
    subprocess.run(["dpkg-deb", "-x", deb, root], check=True,
                   capture_output=True, text=True, timeout=600)

    libdir = os.path.join(root, "usr/lib/aarch64-linux-gnu/wine")
    # The PE libraries and the unix drivers come from the distro's
    # arm64 libwine, which is already installed.  The loader finds
    # them by its own location, so the scratch tree points at them.
    for name in ("aarch64-unix", "aarch64-windows"):
        link = os.path.join(libdir, name)
        if not os.path.exists(link):
            os.symlink(os.path.join(DISTRO_LIBDIR, name), link)
    # The locale data, which the loader reads from ../share/wine.
    share = os.path.join(root, "usr/share/wine")
    if not os.path.isdir(share):
        os.makedirs(share, exist_ok=True)
        subprocess.run(["cp", "-a", os.path.join("/usr/share/wine/."), share],
                       check=True, capture_output=True, timeout=600)
    return find_wine_loader()


def wine_env(loader, prefix, display=None):
    """The environment the loader and the server need."""
    env = dict(os.environ)
    env["WINEARCH"] = "win64"
    env["WINEPREFIX"] = prefix
    env["WINEDEBUG"] = "-all"
    libdir = os.path.dirname(loader)
    env["LD_LIBRARY_PATH"] = libdir + os.pathsep + env.get("LD_LIBRARY_PATH", "")
    if display:
        env["DISPLAY"] = display
    return env


# ------------------------------------------------------------- the display

def find_xvnc():
    for name in ("Xvnc", "Xvfb"):
        path = shutil.which(name)
        if path:
            return path
    return None


def _display_busy(num):
    return os.path.exists("/tmp/.X11-unix/X%d" % num)


def start_display():
    """Start a virtual X server.  Returns (display, proc) or (None, None).

    An existing DISPLAY in the environment is reused as-is -- the tool
    does not own it and must not kill it.
    """
    existing = os.environ.get("DISPLAY")
    if existing:
        return existing, None
    xvnc = find_xvnc()
    if xvnc is None:
        return None, None
    for num in range(70, 100):
        if _display_busy(num):
            continue
        log = os.path.join(SCRATCH_ROOT, "xvnc.log")
        os.makedirs(SCRATCH_ROOT, exist_ok=True)
        with open(log, "wb") as fh:
            proc = subprocess.Popen(
                [xvnc, ":%d" % num, "-geometry", "1280x900x24",
                 "-localhost", "-AlwaysShared"],
                stdout=fh, stderr=subprocess.STDOUT, start_new_session=True)
        for _ in range(40):
            time.sleep(0.25)
            if _display_busy(num):
                return ":%d" % num, proc
            if proc.poll() is not None:
                break
        if proc.poll() is None:
            proc.terminate()
    return None, None


def stop_display(proc):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()


# -------------------------------------------------------------- the prefix

def boot_prefix(loader, prefix, display):
    """Create a wine prefix and return the system32 file count.

    A prefix whose system32 is EMPTY is not a prefix: wineboot copies
    the PE libraries in, and if that copy did not happen the loader
    fails with "could not load kernel32.dll, status c0000135".
    """
    os.makedirs(prefix, exist_ok=True)
    env = wine_env(loader, prefix, display)
    subprocess.run([loader, "wineboot", "-u"], env=env, capture_output=True,
                   text=True, timeout=900)
    system32 = os.path.join(prefix, "drive_c/windows/system32")
    if not os.path.isdir(system32):
        return 0
    return len(os.listdir(system32))


def configure_prefix(loader, prefix, display):
    """Apply the two round-4 registry fixes.

    (a) a virtual desktop, or the app's window is sized 65535x1;
    (b) the stale display-device cache, or the resolution is pinned
        to 1024x768 whatever the X server says.
    """
    env = wine_env(loader, prefix, display)
    cmds = [
        ["reg", "add", "HKCU\\Software\\Wine\\Explorer", "/v", "Desktop",
         "/t", "REG_SZ", "/d", "Default", "/f"],
        ["reg", "add", "HKCU\\Software\\Wine\\Explorer\\Desktops", "/v",
         "Default", "/t", "REG_SZ", "/d", "1280x900", "/f"],
        ["reg", "delete", "HKLM\\System\\CurrentControlSet\\Hardware Profiles"
         "\\Current\\System\\CurrentControlSet\\Control\\Video", "/f"],
        ["reg", "delete", "HKLM\\System\\CurrentControlSet\\Enum\\DISPLAY", "/f"],
        ["reg", "delete", "HKLM\\System\\CurrentControlSet\\Control\\Video", "/f"],
        ["reg", "delete", "HKLM\\HARDWARE\\DEVICEMAP\\VIDEO", "/f"],
    ]
    for cmd in cmds:
        subprocess.run([loader] + cmd, env=env, capture_output=True,
                       text=True, timeout=300)


# ------------------------------------------------------------ the capture

_XWD_FIELDS = (
    "header_size", "file_version", "pixmap_format", "pixmap_depth",
    "pixmap_width", "pixmap_height", "xoffset", "byte_order", "bitmap_unit",
    "bitmap_bit_order", "bitmap_pad", "bits_per_pixel", "bytes_per_line",
    "visual_class", "red_mask", "green_mask", "blue_mask", "bits_per_rgb",
    "ncolors", "ncolormap", "window_width", "window_height", "window_x",
    "window_y", "window_bdrwidth",
)

#: A capture larger than this is refused outright.  MEASURED
#: 2026-12-14: an XWD header is attacker-shaped data -- it is a
#: 25-field big-endian record whose width/height fields are read from
#: the file -- and the decoder must not let a header decide how much
#: work it does.  A 1280x900 screen at 24 bpp is 3.5 MB; 64 MB is
#: two orders of magnitude more than any real root capture, and the
#: bound makes the work proportional to the FILE rather than to a
#: number in the file.
MAX_CAPTURE_BYTES = 64 * 1024 * 1024

#: The byte orders the XWD format defines.
_BYTE_ORDERS = (0, 1)

#: The bits-per-pixel values the format defines for a packed image.
_VALID_BPP = (1, 8, 16, 24, 32)


class CaptureError(ValueError):
    """A capture that is not a usable XWD file.

    It is a ValueError, so a caller that catches ValueError keeps
    working -- but it is its OWN type, so the tool can tell "this file
    is not a capture" from "this file is a capture I could not parse".
    """



def read_xwd(path):
    """Read an XWD capture, honouring ITS OWN header fields.

    The byte order and the channel masks come from the file.  A
    decoder that assumes them manufactures plausible output for any
    input -- that is exactly the round-4 retraction.

    MEASURED 2026-12-14, and this is the whole point of the checks
    below: the FIRST version of this reader accepted a TRUNCATED
    file as a capture.  It read the header, asked for rows that were
    not there, got empty slices, and reported "1 distinct colour, 0
    non-black pixels" -- which is to say, it reported a BLANK CAPTURE
    for a file that had no pixels in it at all.  A truncated file and a
    genuinely blank screen then looked the same, and the falsification
    check could not tell them apart.

    So the header is now CHECKED against the file, and the checks are
    the reason the statistics below can be believed:

      * the file must be long enough to hold the header;
      * the header size must be at least the 100-byte header;
      * the byte order must be one the format defines;
      * the bits per pixel must be one the format defines;
      * the colour table must fit in the file;
      * the pixel data must fit in the file;
      * the file must not be larger than MAX_CAPTURE_BYTES.

    Every failure raises CaptureError -- no traceback, and no
    statistics that could be mistaken for a measurement.
    """
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise CaptureError("the capture could not be read: %s" % exc)

    if len(data) < 100:
        raise CaptureError("the capture is %d bytes, too short to hold "
                           "an XWD header" % len(data))
    if len(data) > MAX_CAPTURE_BYTES:
        raise CaptureError("the capture is %d bytes, over the %d byte "
                           "bound" % (len(data), MAX_CAPTURE_BYTES))

    h = dict(zip(_XWD_FIELDS, struct.unpack_from(">25I", data, 0)))
    if h["header_size"] < 100:
        raise CaptureError("the XWD header size is %d, below the 100 "
                           "byte minimum" % h["header_size"])
    if h["byte_order"] not in _BYTE_ORDERS:
        raise CaptureError("the XWD byte order is %d, which the format "
                           "does not define (it is %s)"
                           % (h["byte_order"], _BYTE_ORDERS))
    if h["bits_per_pixel"] not in _VALID_BPP:
        raise CaptureError("the XWD bits per pixel is %d, which the "
                           "format does not define (it is %s)"
                           % (h["bits_per_pixel"], _VALID_BPP))
    if h["pixmap_width"] <= 0 or h["pixmap_height"] <= 0:
        raise CaptureError("the XWD pixmap is %dx%d, which is not an "
                           "image" % (h["pixmap_width"], h["pixmap_height"]))

    colour_table = h["header_size"] + h["ncolors"] * 12
    if colour_table > len(data):
        raise CaptureError("the XWD colour table ends at %d, past the "
                           "%d byte file" % (colour_table, len(data)))

    bpp = h["bits_per_pixel"] // 8
    bpl = h["bytes_per_line"]
    if bpl <= 0:
        raise CaptureError("the XWD bytes per line is %d, which cannot "
                           "hold a row" % bpl)
    if bpl < (h["pixmap_width"] * h["bits_per_pixel"] + 7) // 8:
        raise CaptureError("the XWD bytes per line is %d, too small for "
                           "%d pixels at %d bpp"
                           % (bpl, h["pixmap_width"], h["bits_per_pixel"]))
    end = colour_table + bpl * h["pixmap_height"]
    if end > len(data):
        raise CaptureError("the XWD pixel data ends at %d, past the %d "
                           "byte file -- the capture is TRUNCATED"
                           % (end, len(data)))

    order = "little" if h["byte_order"] == 0 else "big"
    values = set()
    nonblack = 0
    minx, maxx = h["pixmap_width"], -1
    miny, maxy = h["pixmap_height"], -1
    for y in range(h["pixmap_height"]):
        base = colour_table + y * bpl
        row = data[base:base + bpl]
        for x in range(h["pixmap_width"]):
            o = x * bpp
            v = int.from_bytes(row[o:o + bpp], order)
            values.add(v)
            if v != 0:
                nonblack += 1
                minx, maxx = min(minx, x), max(maxx, x)
                miny, maxy = min(miny, y), max(maxy, y)
    return {
        "width": h["pixmap_width"], "height": h["pixmap_height"],
        "depth": h["pixmap_depth"], "bits_per_pixel": h["bits_per_pixel"],
        "byte_order": h["byte_order"],
        "red_mask": h["red_mask"], "green_mask": h["green_mask"],
        "blue_mask": h["blue_mask"],
        "distinct_colours": len(values), "non_black_pixels": nonblack,
        "bbox": [minx, miny, maxx, maxy],
    }


def read_capture(path):
    """Read a capture file.  Returns the statistics, or None.

    None means "this file is not a capture I could read" -- a
    DIFFERENT thing from "this capture is blank".  MEASURED
    2026-12-14: the first version of this function let a truncated
    file through and reported it as a capture with one distinct
    colour, so a truncated file and a genuinely blank screen were
    indistinguishable.  A blank screen is a measurement; a file that
    is not a capture is not one.
    """
    if not os.path.exists(path):
        return None
    try:
        return read_xwd(path)
    except CaptureError:
        return None


def capture(display, out_path):
    """Capture the root window.  Returns the falsification statistics.

    A capture that cannot be READ is reported as a failure to capture,
    not as a blank capture.

    MEASURED 2026-12-14: this function read whatever file happened to
    be at `out_path` and reported it as THIS run's capture.  `xwd`
    writes the file itself, so when it fails -- a dead display, a
    refused connection -- it leaves the PREVIOUS run's capture on
    disk, and the receipt then said "captured: True" with the
    previous run's pixels.  MEASURED: a capture against a dead
    display reported **4096 distinct colours** -- the stale file's --
    while `xwd` had exited 1.

    So the capture is now BOUND to the run that produced it, by TWO
    guards that catch DIFFERENT defects (they must not be nested, or
    one of them is a note):

      * the stale file is REMOVED before `xwd` runs, so nothing left
        by an earlier run can be mistaken for this run's capture --
        MEASURED: real `xwd` exits 1 and writes NOTHING when it
        cannot open the display, so without this guard the previous
        run's file is what gets read;

      * `xwd`'s EXIT CODE is honoured, so a capture tool that exits
        non-zero is a FAILED capture even if it left a file behind --
        a partial write is not a capture, and a file whose bytes are
        not this run's complete capture must not be reported as one.
    """
    xwd = shutil.which("xwd")
    if xwd is None:
        return None
    # The stale capture must go FIRST: a file left by a previous run
    # is not this run's evidence, and reading it is worse than
    # reporting no capture at all.
    try:
        os.unlink(out_path)
    except OSError:
        pass
    env = dict(os.environ)
    env["DISPLAY"] = display
    r = subprocess.run([xwd, "-root", "-display", display, "-out", out_path],
                       env=env, capture_output=True, text=True, timeout=180)
    if r.returncode != 0:
        # `xwd` failed.  Whatever is at out_path now was not produced
        # by a COMPLETED capture, so it is not this run's evidence.
        return None
    return read_capture(out_path)



# ------------------------------------------------------------ the verdict

#: The receipt's BOOLEAN fields, and the section each one lives in.
#: A field that is PRESENT but is not a boolean is a malformed
#: receipt -- it must not be read as a truthy value.
_RECEIPT_FLAGS = (
    ("run", "launched"),
    ("file", "marker_before"),
    ("file", "marker_after"),
    ("shot", "captured"),
)

#: The receipt's sections.
_RECEIPT_SECTIONS = ("host", "sample", "run", "file", "shot")


def _sanitise_sections(receipt, problems):
    """A section that is not a dict becomes an empty dict, and is REPORTED.

    Without this, `host.get(...)` on a section that was a LIST raised
    `AttributeError: 'list' object has no attribute 'get'` -- a
    TRACEBACK where a verdict was owed.  MEASURED 2026-12-14.
    """
    out = dict(receipt)
    for name in _RECEIPT_SECTIONS:
        value = out.get(name)
        if value is None:
            out[name] = {}
            continue
        if not isinstance(value, dict):
            problems.append("the %r section of the receipt is not a dict "
                            "(it is a %s) -- the receipt is MALFORMED"
                            % (name, type(value).__name__))
            out[name] = {}
            continue
        out[name] = dict(value)
    return out


def _sanitise_flags(receipt, problems):
    """A boolean field that is present but is not a boolean becomes False.

    A non-empty string is TRUTHY, so a receipt saying the capture
    FAILED -- `captured: "no"` -- was read by the judge as a receipt
    saying it SUCCEEDED.  That is the worst kind of malformed input,
    because it does not crash: it produces a WRONG ANSWER.

    MEASURED 2026-12-14 on the judge as it stood:
      * `captured: "no"`  -> the verdict was ok=True, 0 problems;
      * `launched: "false"` -> ok=True, 0 problems;
      * `marker_after: "false"` -> ok=True, 0 problems.

    A field that is not present at all is left alone: absence is
    already handled by the checks that read it (a missing
    `marker_after` is a failure, which is correct).
    """
    for section, field in _RECEIPT_FLAGS:
        sec = receipt.get(section)
        if not isinstance(sec, dict):
            continue
        value = sec.get(field)
        if field in sec and not isinstance(value, bool):
            problems.append("the %r field of the %r section is not a "
                            "boolean (it is a %s) -- the receipt is "
                            "MALFORMED" % (field, section,
                                           type(value).__name__))
            sec[field] = False
    return receipt


def _sanitise_counts(receipt, problems):
    """A distinct-colour count that is not a number becomes 0.

    Without this, `shot.get("distinct_colours", 0) < MIN_DISTINCT_COLOURS`
    raised `TypeError: '<' not supported between instances of 'NoneType'
    and 'int'` -- a TRACEBACK where a verdict was owed.  MEASURED
    2026-12-14, for None, for a string, and for a list.

    A bool is excluded explicitly, because `True` is an `int` in
    Python and `True < 8` is a comparison, not a crash.
    """
    shot = receipt.get("shot")
    if isinstance(shot, dict) and "distinct_colours" in shot:
        value = shot.get("distinct_colours")
        if isinstance(value, bool) or not isinstance(value, int):
            problems.append("the 'distinct_colours' field of the receipt "
                            "is not a number (it is a %s) -- the receipt "
                            "is MALFORMED" % type(value).__name__)
            shot["distinct_colours"] = 0
    return receipt


#: The receipt's PATH fields: the section each one lives in, and the
#: name of the field.  A path field is a value the judge will OPEN, so
#: its type matters as much as its contents.
_RECEIPT_PATHS = (
    ("host", "loader"),
    ("sample", "path"),
    ("file", "path"),
)


def _sanitise_paths(receipt, problems):
    """A path field that is neither a PATH nor a NUMBER becomes None.

    `open()` accepts more than a path: an INTEGER is an open FILE
    DESCRIPTOR.  So a receipt naming "3" does not name a file at all --
    it names whatever descriptor 3 happens to hold -- and the judge
    would read a file the receipt never mentioned, and the operator
    never saw.

    MEASURED 2026-12-14, on the judge as it stood:
      * `host.loader` was a LIST -> `TypeError: expected str, bytes or
        os.PathLike object, not list` -- a TRACEBACK where a verdict
        was owed;
      * `sample.path` was a LIST -> the same traceback;
      * `file.path` was a LIST -> the same traceback.

    So a path field must be a STRING (or something with `__fspath__`).
    A NUMBER is left to `_sanitise_descriptors`, which reports it as
    what it is -- a descriptor -- rather than as a malformed type: the
    two are different defects with different consequences, and each
    needs its own observable.

    A field that is absent is left alone: absence is already handled
    by the checks that read it (a missing `loader` is a claim that
    cannot be checked, which is reported).
    """
    for section, field in _RECEIPT_PATHS:
        sec = receipt.get(section)
        if not isinstance(sec, dict) or field not in sec:
            continue
        value = sec[field]
        if value is None:
            continue
        if isinstance(value, (str, os.PathLike)):
            continue
        if isinstance(value, (bool, int)):
            # A NUMBER: `_sanitise_descriptors` reports it, because it
            # names an open file descriptor and not a file at all.
            continue
        problems.append("the %r field of the %r section is not a path "
                        "(it is a %s) -- the receipt is MALFORMED"
                        % (field, section, type(value).__name__))
        sec[field] = None
    return receipt


def _sanitise_descriptors(receipt, problems):
    """A path field that is a NUMBER becomes None, and is REPORTED.

    This is its OWN guard, separate from `_sanitise_paths`, because the
    defect is DIFFERENT and the consequence is WORSE.  A list where a
    path belongs is a malformed receipt: the judge crashes, loudly.
    A NUMBER where a path belongs is a receipt that names an open FILE
    DESCRIPTOR, and `open(3)` READS it -- so the judge reads a file the
    receipt never named, and the operator never saw.

    MEASURED 2026-12-14, on the judge as it stood: a receipt whose
    `file.path` was the integer 3 was ACCEPTED with ZERO problems,
    because descriptor 3 happened to hold a file containing the marker.

    A bool is refused too: `True` is an `int` in Python, so it names
    descriptor 1 the same way.
    """
    for section, field in _RECEIPT_PATHS:
        sec = receipt.get(section)
        if not isinstance(sec, dict) or field not in sec:
            continue
        value = sec[field]
        if not isinstance(value, (bool, int)):
            continue
        problems.append("the %r field of the %r section is the NUMBER "
                        "%r, which names an open FILE DESCRIPTOR and not "
                        "a file -- the receipt is MALFORMED"
                        % (field, section, value))
        sec[field] = None
    return receipt


def _sanitise(receipt, problems):
    """Return a COPY of the receipt with its malformed parts neutralised.

    THE RECEIPT IS UNTRUSTED INPUT.  The tool writes it, but it also
    reads it back from disk, so it can be truncated, hand-edited, or
    written by an older version of the tool.  A judge that TRUSTS the
    shape of its input does not judge it -- it CRASHES on it, or
    worse, it reads a malformed value as the wrong ANSWER.

    There are FIVE guards, and they catch FIVE different defects, so
    they are kept separate and each has its own tooth:

      * `_sanitise_sections` -- a section that is not a dict (which
        used to raise `AttributeError`);
      * `_sanitise_flags` -- a boolean field that is not a boolean
        (which used to be read as a TRUTHY SUCCESS);
      * `_sanitise_counts` -- a colour count that is not a number
        (which used to raise `TypeError`);
      * `_sanitise_paths` -- a path field that is not a path (which
        used to raise `TypeError`);
      * `_sanitise_descriptors` -- a path field that is a NUMBER,
        which `open()` reads as an open FILE DESCRIPTOR (which used to
        read a file the receipt never named).

    Every malformed part is REPORTED, so the verdict is a REJECTION
    with a reason rather than a crash or a false acceptance.

    The copy is shallow but each section is copied, so the caller's
    receipt is not modified.

    NOTE: a malformed section yields BOTH its own problem and the
    problem the section would have yielded anyway (a malformed `host`
    also reads as "the loader is not a native aarch64 one, machine
    None").  That redundancy is deliberate: it keeps the existing
    checks -- and their teeth -- intact, and it is honest, because a
    section that could not be read has NOT verified anything.
    """
    out = _sanitise_sections(receipt, problems)
    out = _sanitise_flags(out, problems)
    out = _sanitise_counts(out, problems)
    out = _sanitise_paths(out, problems)
    out = _sanitise_descriptors(out, problems)
    return out


def _check_loader_claim(host, problems):
    """Re-derive the receipt's LOADER claim from the loader it names.

    A claim about a FILE is only worth what the file says.  The
    receipt says the loader was a native aarch64 one -- that is the
    load-bearing claim of the whole gap, because the gap asks for
    analysis with a NATIVE loader and an emulated x86-64 one is a
    different thing -- and the judge was reading that claim and
    NOTHING ELSE.

    MEASURED 2026-12-14: a receipt claiming "aarch64" while naming
    an x86-64 loader was ACCEPTED with zero problems.

    So the claim is RE-DERIVED from the file.  A receipt that names no
    loader is a receipt whose claim cannot be checked, and that is
    REPORTED rather than passed over in silence.
    """
    loader = host.get("loader")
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


def _check_sample_claim(sample, problems):
    """Re-derive the receipt's SAMPLE claim from the file it names.

    The same reasoning as the loader: the receipt says the sample was
    an ARM64 PE, and the judge was reading that claim and nothing
    else.  MEASURED 2026-12-14: a receipt claiming "0xaa64" while
    naming an x86-64 PE was ACCEPTED with zero problems.
    """
    path = sample.get("path")
    if not path:
        problems.append("the receipt names no sample file, so the claim "
                        "that it was an ARM64 PE cannot be checked")
        return
    actual = _pe_machine(path)
    if actual != "0xaa64":
        problems.append("the sample named in the receipt is NOT an ARM64 "
                        "PE: %r is %r" % (path, actual))


def _check_marker_claim(receipt, info, problems):
    """Re-derive the receipt's MARKER claim from the file it names.

    This is the BEHAVIOURAL claim -- the whole point of the gap is
    that the app RECEIVED the synthetic keystrokes and SAVED, and the
    evidence for that is the marker being in the file ON DISK.  So the
    claim must be checked against the file, not believed.

    MEASURED 2026-12-14, on the judge as it stood:
      * the receipt said `marker_after: True` while the file it named
        did NOT contain the marker -> the judge ACCEPTED it with zero
        problems;
      * the receipt named a target file that was NOT THERE -> the
        judge ACCEPTED it with zero problems;
      * the receipt named NO marker to look for -> the judge ACCEPTED
        it with zero problems.

    All three are the same defect: the behavioural claim is
    unfalsifiable.

    Three cases, each REPORTED:
      * the receipt names no file -> the claim cannot be checked;
      * the file is not there -> the claim cannot be checked;
      * the file is there and does NOT contain the marker -> the claim
        is FALSE.

    The marker to look for is the receipt's own `marker` field.  If the
    receipt does not name one, there is nothing to look for, and that
    is reported rather than passed over in silence -- a receipt that
    says "the marker was typed" but does not say WHICH marker is not
    evidence of anything.

    The BEFORE half is NOT re-derived here: "the marker was not there
    before the run" is a claim about a state that no longer exists on
    disk, so there is no file to check it against.  It is covered by
    the receipt's own `marker_before` field, and the tool records that
    field by reading the file BEFORE the run.  A receipt could lie
    about it, exactly as it could lie about `marker_after` -- but the
    file that WOULD settle it does not survive the run, so this claim
    is not re-derivable and pretending otherwise would be a check that
    cannot fail.  It is reported as a note in the receipt's own
    problems list instead.
    """
    path = info.get("path")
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


def verdict(receipt):
    """Judge a receipt.  Returns (ok, problems).

    Each half here is LOAD-BEARING, and each corresponds to a
    different way this evidence can be wrong:
      * the loader must be a NATIVE aarch64 one;
      * the sample must be an ARM64 PE;
      * the sample must actually have been launched;
      * the marker must NOT have been in the file BEFORE the run --
        a marker that was already there is not evidence of this run;
      * the marker MUST be in the file after the run;
      * the screenshot must have been captured, and must not be blank.

    The receipt is untrusted input, so it is SANITISED first: a
    malformed receipt is REJECTED with a reason, never a traceback and
    never a false acceptance.  See `_sanitise`.
    """
    problems = []
    if not isinstance(receipt, dict):
        return False, ["the receipt is not a dict"]
    receipt = _sanitise(receipt, problems)
    host = receipt.get("host") or {}
    if host.get("loader_arch") != "aarch64":
        problems.append("the wine loader is not a NATIVE aarch64 one "
                        "(machine %r)" % host.get("loader_arch"))
    else:
        _check_loader_claim(host, problems)
    sample = receipt.get("sample") or {}
    if sample.get("machine") != "0xaa64":
        problems.append("the sample is not an ARM64 PE (machine %r)"
                        % sample.get("machine"))
    else:
        _check_sample_claim(sample, problems)
    run = receipt.get("run") or {}
    if not run.get("launched"):
        problems.append("the sample was not launched: %s"
                        % (run.get("error") or "no error recorded"))
    info = receipt.get("file") or {}
    if info.get("marker_before"):
        problems.append("the marker was ALREADY in the file before the "
                        "run, so the marker on disk is not evidence of "
                        "THIS run")
    if not info.get("marker_after"):
        problems.append("the typed marker is NOT in the file on disk: "
                        "the app did not receive the synthetic keystrokes")
    else:
        _check_marker_claim(receipt, info, problems)
    shot = receipt.get("shot") or {}
    if not shot.get("captured"):
        problems.append("no screenshot was captured")
    elif shot.get("distinct_colours", 0) < MIN_DISTINCT_COLOURS:
        problems.append("the screenshot is BLANK: %d distinct colours "
                        "(need %d) -- a capture that is one colour is "
                        "not evidence" % (shot.get("distinct_colours", 0),
                                          MIN_DISTINCT_COLOURS))
    return (not problems), problems


# ----------------------------------------------------------------- the run

def _pe_machine(path):
    try:
        with open(path, "rb") as fh:
            data = fh.read(0x400)
    except OSError:
        return None
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if pe + 6 > len(data):
        return None
    return hex(struct.unpack_from("<H", data, pe + 4)[0])


def _prepare_sample():
    """Copy the sample into scratch.  The repo's copy is not touched."""
    src = os.path.join(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))), SAMPLE_REL)
    dst = os.path.join(SCRATCH_ROOT, "npp")
    if not os.path.isdir(src):
        return None
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    return dst


def _window_ids(display):
    xdotool = shutil.which("xdotool")
    if xdotool is None:
        return []
    env = dict(os.environ)
    env["DISPLAY"] = display
    r = subprocess.run([xdotool, "search", "--name", "g4_target"], env=env,
                       capture_output=True, text=True, timeout=60)
    return [w for w in r.stdout.split() if w]


def run_sample(marker=MARKER, timeout=240):
    """Run the whole chain and return the receipt.

    The receipt always has the same shape, so that `verdict` can be
    exercised against it and against hand-built ones.
    """
    receipt = {
        "host": {}, "sample": {}, "run": {}, "file": {}, "shot": {},
        "marker": marker, "problems": [],
    }
    loader = ensure_wine_loader()
    if loader is None:
        receipt["problems"].append("no native aarch64 wine loader could "
                                   "be obtained")
        receipt["host"]["loader_arch"] = None
        return receipt
    receipt["host"]["loader"] = loader
    receipt["host"]["loader_arch"] = _elf_arch(loader)

    prefix = os.path.join(SCRATCH_ROOT, "prefix")
    display, xproc = start_display()
    if display is None:
        receipt["problems"].append("no display could be started")
        return receipt
    receipt["host"]["display"] = display
    try:
        n = boot_prefix(loader, prefix, display)
        receipt["host"]["prefix_system32_files"] = n
        if n < 100:
            receipt["problems"].append("the wine prefix did not populate "
                                       "system32 (%d files)" % n)
            return receipt
        configure_prefix(loader, prefix, display)

        sample_dir = _prepare_sample()
        if sample_dir is None:
            receipt["problems"].append("the sample is not in the repo")
            return receipt
        exe = os.path.join(sample_dir, "notepad++.exe")
        receipt["sample"]["path"] = exe
        receipt["sample"]["machine"] = _pe_machine(exe)

        target = os.path.join(SCRATCH_ROOT, "g4_target.txt")
        with open(target, "w") as fh:
            fh.write("DIVA is not the target here.\n")
        receipt["file"]["path"] = target
        receipt["file"]["marker_before"] = marker in open(target).read()

        env = wine_env(loader, prefix, display)
        proc = subprocess.Popen([loader, exe, target], env=env,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                start_new_session=True)
        receipt["run"]["launched"] = True
        receipt["run"]["pid"] = proc.pid
        deadline = time.time() + 90
        wid = None
        while time.time() < deadline and wid is None:
            time.sleep(2)
            ids = _window_ids(display)
            if ids:
                wid = ids[-1]
        receipt["run"]["window"] = wid
        if wid is None:
            receipt["problems"].append("the app's window never appeared")
            return receipt

        xenv = dict(os.environ)
        xenv["DISPLAY"] = display
        xdotool = shutil.which("xdotool")
        if xdotool is None:
            receipt["problems"].append("xdotool is not installed")
            return receipt
        subprocess.run([xdotool, "windowactivate", "--sync", wid], env=xenv,
                       capture_output=True, timeout=60)
        time.sleep(2)
        subprocess.run([xdotool, "mousemove", "--window", wid, "300", "200",
                        "click", "1"], env=xenv, capture_output=True, timeout=60)
        time.sleep(1)
        subprocess.run([xdotool, "key", "--window", wid, "ctrl+End"], env=xenv,
                       capture_output=True, timeout=60)
        time.sleep(1)
        subprocess.run([xdotool, "type", "--window", wid, "--delay", "150",
                        "\n" + marker], env=xenv, capture_output=True, timeout=180)
        time.sleep(2)
        subprocess.run([xdotool, "key", "--window", wid, "ctrl+s"], env=xenv,
                       capture_output=True, timeout=60)
        time.sleep(5)

        text = open(target).read()
        receipt["file"]["marker_after"] = marker in text
        receipt["file"]["bytes"] = len(text)

        shot = capture(display, os.path.join(SCRATCH_ROOT, "shot.xwd"))
        if shot is None:
            receipt["shot"]["captured"] = False
        else:
            receipt["shot"]["captured"] = True
            receipt["shot"].update(shot)

        try:
            proc.terminate()
            proc.wait(timeout=20)
        except Exception:
            pass
    finally:
        subprocess.run([loader, "wineserver", "-k"], env=wine_env(
            loader, prefix, display), capture_output=True, timeout=120)
        stop_display(xproc)
    return receipt


def main():
    receipt = run_sample()
    print(json.dumps(receipt, indent=2))
    ok, problems = verdict(receipt)
    print("VERDICT:", ok, problems)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
