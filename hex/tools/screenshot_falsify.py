#!/usr/bin/env python3
"""G4 -- a screenshot must pass a falsification check before it is admissible.

THE FAULT THIS TOOL EXISTS FOR
-------------------------------
Round 4 (`notes/round4-notepadpp-gates.md`) recorded this, verbatim:

    "This retracted an earlier round-4 claim that the Notepad++ splash
     screen rendered.  The framebuffer was black from the start."

and the cause:

    "The old decoder unpacked pixels big-endian and hard-coded
     `0xFF0000 = red`.  Applied to a **completely black** framebuffer it
     produced a *plausible-looking photograph of a chair*."

So the platform once accepted a picture of a chair as a screenshot.  The
defect was not in the sample and not in the environment: the DECODER
manufactured colour, and the pipeline had no way to tell.

> **A capture that is 100% one colour is not evidence of anything, and a
> wrong decoder can manufacture a colourful picture out of it.**

WHAT THIS TOOL DOES
--------------------
It measures a capture and returns a VERDICT, not a description.

P33 names the minimum content of the check:

> "Minimum: distinct-colour count, non-black pixel count, and the
>  bounding box of non-black pixels."

so those three are measured, exactly as named, plus the two things that
make the verdict usable rather than decorative:

  * a **luminance histogram** and a **dominant-colour fraction**, so a
    reader can see WHY a capture was rejected;
  * a **cross-check against the capture's own source**: when the raw XWD
    is available, the PNG is decoded from it again and the two are
    compared pixel for pixel.  A picture that does not match its own
    source is manufactured evidence, however colourful it is.

THE VERDICTS
-------------
  * `ADMISSIBLE`   -- the capture shows real structure;
  * `REJECTED`     -- the capture is blank/flat, or does not match its
                      source, so it proves nothing;
  * `UNVERIFIABLE` -- the capture is real but cannot be cross-checked
                      (a crop of a larger source), or is unreadable.

Two rules make the verdict usable:

  * **A flat capture is REJECTED, never silently passed.**  A capture
    that is one colour is not a weak observation, it is a
    non-observation.
  * **A rejection is not a verdict about the application.**  A blank
    capture is exactly what a broken renderer produces, so the tool
    records the cause as `environment-or-sample`, NOT "the sample did
    nothing".  Two thirds of the round-4 root causes were environment.

MEASURED THRESHOLDS, NOT INVENTED ONES
---------------------------------------
Every default threshold is measured against the real round-4 capture
corpus (`work/samples/round4/notepadpp/`), which holds 34 real captures
in three measured states:

    12 captures  fully black           (the Wine renderer never painted)
     6 captures  a 9x35 window border   (the frame painted, the client
                                         area did not)
     9 captures  a real screen          (the XFCE desktop, the Notepad++
                                         window, the d32 captures)
     1 capture   the control            (`np-control-xterm.xwd`: a plain
                                         xterm through the SAME capture
                                         pipeline, 14.97% non-black and
                                         379 distinct colours)

The thresholds are set so that the CONTROL is admissible and every
measured blank is rejected.  They are printed in every receipt, so a
reader can see what was applied.

THE CHECK IS NOT A BLACKLIST
-----------------------------
Rejecting flat captures is necessary but not sufficient.  Measured on
this corpus: the round-4 buggy decoder turns the CORRECT capture
`np-fresh-root.xwd` into an image with **1319** distinct colours where
the correct decode has **487** -- the wrong decoder produces MORE
colour, so a colour count alone cannot catch it.  That is why the
cross-check against the source exists, and why the tool says so
plainly when there is no source to check against.

Usage:
    python3 tools/screenshot_falsify.py CAPTURE [CAPTURE ...] [--json]
    python3 tools/screenshot_falsify.py --cross-check PNG XWD [--json]
    python3 tools/screenshot_falsify.py --self-test
"""
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
CORPUS = os.path.join(BASE, "work", "samples", "round4", "notepadpp")


# ------------------------------------------------------------------ defaults
# MEASURED against the round-4 corpus (see the module docstring).
DEFAULTS = {
    # a capture with fewer distinct colours than this is flat
    "min_distinct_colours": 2,
    # a capture with fewer than this fraction of LIT pixels is blank.
    # "Lit" means any channel >= lit_threshold, because a framebuffer of
    # (1,1,1) is not literally black but carries no more information
    # than black does.
    "min_lit_fraction": 0.001,            # 0.1%
    # the content bounding box must be at least this many pixels wide
    # and tall, so a 9x35 window border is not mistaken for structure
    "min_bbox_width": 16,
    "min_bbox_height": 16,
    # the content bounding box must cover at least this fraction of the
    # frame
    "min_bbox_fraction": 0.0005,          # 0.05%
    # a pixel counts as lit if any channel is at least this value
    "lit_threshold": 16,
}


# ------------------------------------------------------------------ decoding
def _shift(mask):
    """Bit offset of a contiguous mask like 0xFF0000 -> 16."""
    if not mask:
        return None
    sh = 0
    m = mask
    while m and not (m & 1):
        m >>= 1
        sh += 1
    return sh


def read_xwd_header(path):
    """The XWD header fields the decoder must honour.

    MEASURED TRAP (round 4): the HEADER fields are always big-endian, but
    the PIXEL DATA follows the header's `byte_order` field, and the
    channel bit positions come from `rmask`/`gmask`/`bmask`.  A decoder
    that ignores those fields produces a plausible-looking but WRONG
    image -- that is how round 4 produced a "photo of a chair" out of a
    black X screen.
    """
    with open(path, "rb") as fh:
        head = fh.read(100)
    if len(head) < 100:
        raise ValueError("XWD file shorter than its 100-byte header")
    fields = struct.unpack(">25I", head)
    keys = ("header_size", "file_version", "pixmap_format", "pixmap_depth",
            "pixmap_width", "pixmap_height", "xoffset", "byte_order",
            "bitmap_unit", "bitmap_bit_order", "bitmap_pad",
            "bits_per_pixel", "bytes_per_line", "visual_class", "red_mask",
            "green_mask", "blue_mask", "bits_per_rgb", "colormap_entries",
            "ncolors", "window_width", "window_height", "window_x",
            "window_y", "window_bdrwidth")
    return dict(zip(keys, fields))


def decode_xwd(path):
    """Decode an XWD file to raw RGB, honouring byte_order and the masks.

    Returns (width, height, rgb_bytes, header).
    """
    hdr = read_xwd_header(path)
    with open(path, "rb") as fh:
        blob = fh.read()
    width = hdr["pixmap_width"]
    height = hdr["pixmap_height"]
    bpp = hdr["bits_per_pixel"]
    stride = hdr["bytes_per_line"]
    off = hdr["header_size"] + hdr["ncolors"] * 12
    data = blob[off:off + stride * height]
    if len(data) < stride * height:
        raise ValueError("XWD pixel data truncated: %d of %d bytes"
                         % (len(data), stride * height))
    byte_order = hdr["byte_order"]
    endian = ">" if byte_order else "<"
    rs = _shift(hdr["red_mask"])
    gs = _shift(hdr["green_mask"])
    bs = _shift(hdr["blue_mask"])
    if rs is None or gs is None or bs is None:
        raise ValueError("unsupported visual masks %x %x %x"
                         % (hdr["red_mask"], hdr["green_mask"], hdr["blue_mask"]))
    out = bytearray(width * height * 3)
    i = 0
    for y in range(height):
        row = data[y * stride:(y + 1) * stride]
        if bpp == 32:
            pixels = struct.unpack("%s%dI" % (endian, width), row[:width * 4])
        elif bpp == 24:
            # MEASURED (2026-12-10, this host): a bpp=24 XWD whose
            # bytes_per_line is width*4 does NOT store four bytes per
            # pixel -- the pixels are 3 bytes each, packed
            # contiguously, and the rest of the row is padding.  Reading
            # 4 bytes per pixel here produces a picture whose text is
            # garbage; reading 3 produces legible text.  So the pixel
            # size comes from bpp, and bytes_per_line is the STRIDE,
            # which may exceed width*3.
            step = bpp // 8
            pixels = []
            for x in range(width):
                c = row[x * step:x * step + 3]
                if len(c) < 3:
                    raise ValueError("row %d truncated at pixel %d" % (y, x))
                if not byte_order:
                    pixels.append((c[2] << 16) | (c[1] << 8) | c[0])
                else:
                    pixels.append((c[0] << 16) | (c[1] << 8) | c[2])
        else:
            raise ValueError("unsupported bits_per_pixel %d" % bpp)
        for v in pixels:
            out[i] = (v >> rs) & 0xFF
            out[i + 1] = (v >> gs) & 0xFF
            out[i + 2] = (v >> bs) & 0xFF
            i += 3
    return width, height, bytes(out), hdr


def decode_png(path):
    """Decode a PNG to raw RGB.  Uses Pillow when it is available."""
    try:
        from PIL import Image
    except ImportError:
        raise ValueError("PNG decoding needs Pillow")
    with Image.open(path) as im:
        return im.size[0], im.size[1], im.convert("RGB").tobytes(), None


def decode_xwd_round4_buggy(path):
    """The round-4 decoder, reproduced exactly, as a CONTROL.

    It reads FOUR bytes per pixel whatever the header says, unpacks them
    big-endian, and hard-codes 0xFF0000 = red.  Applied to a capture
    whose real pixels are 3 bytes wide it manufactures colour.
    """
    with open(path, "rb") as fh:
        blob = fh.read()
    hdr = read_xwd_header(path)
    width = hdr["pixmap_width"]
    height = hdr["pixmap_height"]
    stride = hdr["bytes_per_line"]
    off = hdr["header_size"] + hdr["ncolors"] * 12
    data = blob[off:off + stride * height]
    out = bytearray(width * height * 3)
    i = 0
    for y in range(height):
        row = data[y * stride:(y + 1) * stride]
        for x in range(width):
            c = row[x * 4:x * 4 + 4]
            if len(c) < 4:
                break
            v = struct.unpack(">I", c)[0]
            out[i] = (v >> 16) & 0xFF
            out[i + 1] = (v >> 8) & 0xFF
            out[i + 2] = v & 0xFF
            i += 3
    return width, height, bytes(out), hdr


# ------------------------------------------------------------------ measuring
def measure(width, height, rgb, thresholds=None):
    """Measure a decoded capture.  Deterministic, no dependencies."""
    th = dict(DEFAULTS)
    if thresholds:
        th.update(thresholds)
    lit_thr = th["lit_threshold"]
    total = width * height
    if total == 0:
        raise ValueError("capture has no pixels")
    counts = {}
    black = 0
    lit = 0
    minx, miny, maxx, maxy = width, height, -1, -1
    nminx, nminy, nmaxx, nmaxy = width, height, -1, -1
    lum_hist = [0] * 16          # 16 luminance buckets, 0..15
    for y in range(height):
        base = y * width * 3
        for x in range(width):
            o = base + x * 3
            c = (rgb[o], rgb[o + 1], rgb[o + 2])
            counts[c] = counts.get(c, 0) + 1
            lum = (c[0] * 299 + c[1] * 587 + c[2] * 114) // 1000
            lum_hist[lum if lum < 16 else 15] += 1
            if c == (0, 0, 0):
                black += 1
            else:
                if x < nminx:
                    nminx = x
                if x > nmaxx:
                    nmaxx = x
                if y < nminy:
                    nminy = y
                if y > nmaxy:
                    nmaxy = y
            if max(c) >= lit_thr:
                lit += 1
                if x < minx:
                    minx = x
                if x > maxx:
                    maxx = x
                if y < miny:
                    miny = y
                if y > maxy:
                    maxy = y
    dominant = max(counts.items(), key=lambda kv: kv[1])
    if maxx < 0:
        bbox = None
        bbox_w = bbox_h = 0
        bbox_area = 0
    else:
        bbox = [minx, miny, maxx, maxy]
        bbox_w = maxx - minx + 1
        bbox_h = maxy - miny + 1
        bbox_area = bbox_w * bbox_h
    if nmaxx < 0:
        nbbox = None
    else:
        nbbox = [nminx, nminy, nmaxx, nmaxy]
    return {
        "width": width,
        "height": height,
        "total_pixels": total,
        # P33's three named minimums
        "distinct_colours": len(counts),
        "non_black_pixels": total - black,
        "non_black_fraction": (total - black) / total,
        "bbox_of_non_black": nbbox,
        "bbox_of_content": bbox,
        # the rest of the receipt
        "black_pixels": black,
        "lit_pixels": lit,
        "lit_fraction": lit / total,
        "bbox_width": bbox_w,
        "bbox_height": bbox_h,
        "bbox_fraction": bbox_area / total,
        "dominant_colour": list(dominant[0]),
        "dominant_colour_fraction": dominant[1] / total,
        "luminance_histogram": lum_hist,
        "thresholds": th,
    }


def _falsification_reasons(m):
    """The reasons a capture fails the falsification check."""
    th = m["thresholds"]
    reasons = []
    if m["distinct_colours"] < th["min_distinct_colours"]:
        reasons.append(
            "flat capture: %d distinct colour(s) (minimum %d) -- a capture "
            "that is one colour is not evidence of anything"
            % (m["distinct_colours"], th["min_distinct_colours"]))
    if m["lit_fraction"] < th["min_lit_fraction"]:
        reasons.append(
            "blank capture: %.4f%% of pixels are lit (minimum %.4f%%)"
            % (100 * m["lit_fraction"], 100 * th["min_lit_fraction"]))
    if m["bbox_width"] < th["min_bbox_width"] or \
            m["bbox_height"] < th["min_bbox_height"]:
        reasons.append(
            "degenerate content box: %dx%d pixels (minimum %dx%d)"
            % (m["bbox_width"], m["bbox_height"],
               th["min_bbox_width"], th["min_bbox_height"]))
    elif m["bbox_fraction"] < th["min_bbox_fraction"]:
        reasons.append(
            "content box covers %.4f%% of the frame (minimum %.4f%%)"
            % (100 * m["bbox_fraction"], 100 * th["min_bbox_fraction"]))
    return reasons


def falsify(path, thresholds=None):
    """Falsify ONE capture.  Returns the receipt dict."""
    receipt = {"capture": os.path.abspath(path), "verdict": None,
               "reasons": [], "metrics": None, "source": "pixels-only"}
    if not os.path.exists(path):
        receipt["verdict"] = "UNREADABLE"
        receipt["reasons"].append("file does not exist")
        return receipt
    try:
        low = path.lower()
        if low.endswith(".xwd"):
            width, height, rgb, hdr = decode_xwd(path)
            receipt["source_format"] = "xwd"
            receipt["header"] = hdr
        elif low.endswith(".png"):
            width, height, rgb, hdr = decode_png(path)
            receipt["source_format"] = "png"
        else:
            receipt["verdict"] = "UNREADABLE"
            receipt["reasons"].append("unsupported capture format: %s"
                                       % os.path.splitext(path)[1])
            return receipt
    except Exception as exc:
        receipt["verdict"] = "UNREADABLE"
        receipt["reasons"].append("%s: %s" % (type(exc).__name__, exc))
        return receipt

    m = measure(width, height, rgb, thresholds)
    receipt["metrics"] = m
    reasons = _falsification_reasons(m)
    if reasons:
        receipt["verdict"] = "REJECTED"
        receipt["reasons"] = reasons
        receipt["cause"] = "environment-or-sample"
        receipt["cause_note"] = (
            "a blank capture is what a broken renderer produces; this "
            "verdict does NOT say the sample did nothing")
    else:
        receipt["verdict"] = "ADMISSIBLE"
        receipt["reasons"].append(
            "the capture shows real structure (%.4f%% of pixels lit, %d "
            "distinct colours, content box %dx%d)"
            % (100 * m["lit_fraction"], m["distinct_colours"],
               m["bbox_width"], m["bbox_height"]))
    return receipt


def cross_check(png_path, xwd_path, thresholds=None):
    """Falsify a PNG against the XWD it was decoded from.

    This is the check that catches the round-4 defect: a picture that
    does not match its own source is manufactured evidence, however
    colourful it is.
    """
    receipt = {"capture": os.path.abspath(png_path),
               "source_xwd": os.path.abspath(xwd_path),
               "verdict": None, "reasons": [], "metrics": None,
               "source": "cross-checked"}
    if not (os.path.exists(png_path) and os.path.exists(xwd_path)):
        receipt["verdict"] = "UNREADABLE"
        receipt["reasons"].append("capture or its XWD source is missing")
        return receipt
    try:
        pw, ph, prgb, _ = decode_png(png_path)
        xw, xh, xrgb, hdr = decode_xwd(xwd_path)
    except Exception as exc:
        receipt["verdict"] = "UNREADABLE"
        receipt["reasons"].append("%s: %s" % (type(exc).__name__, exc))
        return receipt
    receipt["png"] = {"width": pw, "height": ph}
    receipt["xwd"] = {"width": xw, "height": xh}
    receipt["header"] = hdr
    receipt["metrics"] = measure(pw, ph, prgb, thresholds)
    if (pw, ph) != (xw, xh):
        receipt["verdict"] = "UNVERIFIABLE"
        receipt["reasons"].append(
            "the PNG is %dx%d but its XWD source is %dx%d -- a crop or a "
            "partial capture cannot be cross-checked against the full "
            "source, so no verdict about the source is possible"
            % (pw, ph, xw, xh))
        receipt["cause"] = "crop-or-partial"
        return receipt
    if prgb != xrgb:
        diff = sum(1 for i in range(0, len(prgb), 3)
                   if prgb[i:i + 3] != xrgb[i:i + 3])
        receipt["verdict"] = "REJECTED"
        receipt["reasons"].append(
            "decode mismatch: %d of %d pixels differ from the XWD source -- "
            "a picture that does not match its own source is manufactured "
            "evidence" % (diff, pw * ph))
        receipt["cause"] = "decoder"
        return receipt
    receipt["verdict"] = "ADMISSIBLE"
    receipt["reasons"].append(
        "the PNG is byte-identical to its XWD source (%dx%d, %d pixels)"
        % (pw, ph, pw * ph))
    return receipt


# ------------------------------------------------------------------ report
def _fmt(receipt):
    lines = ["capture : %s" % receipt["capture"]]
    if receipt.get("source_xwd"):
        lines.append("source  : %s" % receipt["source_xwd"])
    if receipt.get("source_format"):
        lines.append("format  : %s" % receipt["source_format"])
    lines.append("VERDICT : %s" % receipt["verdict"])
    if receipt.get("cause"):
        lines.append("cause   : %s" % receipt["cause"])
    for r in receipt["reasons"]:
        lines.append("  - %s" % r)
    m = receipt.get("metrics")
    if m:
        lines.append("distinct colours  : %d" % m["distinct_colours"])
        lines.append("non-black pixels  : %d of %d (%.4f%%)"
                     % (m["non_black_pixels"], m["total_pixels"],
                        100 * m["non_black_fraction"]))
        lines.append("lit pixels        : %d (%.4f%%)"
                     % (m["lit_pixels"], 100 * m["lit_fraction"]))
        lines.append("bbox of non-black : %s" % (m["bbox_of_non_black"],))
        lines.append("bbox of content   : %s" % (m["bbox_of_content"],))
        lines.append("dominant colour   : %s at %.4f%%"
                     % (m["dominant_colour"],
                        100 * m["dominant_colour_fraction"]))
    return "\n".join(lines)


def crafted_controls():
    """Three crafted captures, one per falsification rule.

    Each is built so that EXACTLY ONE rule rejects it, so a rule can be
    shown to have teeth on its own -- if two rules rejected the same
    capture, removing one would change nothing and the rule would look
    redundant.

      flat   -- one colour, but fully lit and full-frame, so only the
                "one colour is not evidence" rule can reject it;
      blank  -- many colours, but so few lit pixels that only the
                "blank proves nothing" rule can reject it;
      box    -- fully lit, many colours, but the content occupies a
                9x9 box, so only the "degenerate content box" rule can
                reject it.

    Returns {name: png_path}.  Returns {} when Pillow is unavailable.
    """
    try:
        from PIL import Image
    except ImportError:
        return {}
    out_dir = os.path.join(BASE, "work", "tmp", "w9-crafted")
    try:
        os.makedirs(out_dir, exist_ok=True)
    except OSError:
        return {}
    out = {}

    # --- flat: a single non-black colour, fully lit, full frame -------
    im = Image.new("RGB", (64, 64), (255, 255, 255))
    p = os.path.join(out_dir, "control-flat.png")
    im.save(p)
    out["flat"] = p

    # --- blank: many colours, scattered, but very few lit pixels ------
    im = Image.new("RGB", (640, 480), (0, 0, 0))
    for i in range(20):
        x = 10 + i * 30
        y = 10 + (i % 7) * 60
        im.putpixel((x, y), (10 + i, 20 + i, 30 + i))
    p = os.path.join(out_dir, "control-blank.png")
    im.save(p)
    out["blank"] = p

    # --- box: fully lit, many colours, but a 9x9 content box ---------
    im = Image.new("RGB", (32, 32), (0, 0, 0))
    for i in range(81):
        x = 10 + (i % 9)
        y = 10 + (i // 9)
        im.putpixel((x, y), (10 + i * 2, 20 + i, 30 + i * 3))
    p = os.path.join(out_dir, "control-box.png")
    im.save(p)
    out["box"] = p
    return out


def _selftest():
    """The tool must be able to FAIL.  It is checked against the real
    round-4 corpus and against crafted captures, including the round-4
    defect reproduced exactly."""
    lines = []
    failures = []

    def check(label, ok, detail):
        lines.append("%-34s %s" % (label, detail))
        if not ok:
            failures.append("%s: %s" % (label, detail))

    # 1. the measured blank captures must be REJECTED
    for name in ("npp-arm64-full.xwd", "np-probe-empty-root.xwd",
                 "np-fresh-byid.xwd"):
        p = os.path.join(CORPUS, name)
        if not os.path.exists(p):
            failures.append("missing corpus capture %s" % name)
            continue
        r = falsify(p)
        check("blank %s" % name, r["verdict"] == "REJECTED",
              "-> %s" % r["verdict"])

    # 2. the measured window-border captures must be REJECTED too: they
    #    are NOT blank (311 lit pixels) but they carry no content
    for name in ("np-cleared-root.xwd", "npp-final-active.xwd"):
        p = os.path.join(CORPUS, name)
        if not os.path.exists(p):
            failures.append("missing corpus capture %s" % name)
            continue
        r = falsify(p)
        check("border-only %s" % name, r["verdict"] == "REJECTED",
              "-> %s (%d lit px)" % (r["verdict"],
                                    r["metrics"]["lit_pixels"]))

    # 3. the measured control must be ADMISSIBLE
    control = os.path.join(CORPUS, "np-control-xterm.xwd")
    if not os.path.exists(control):
        failures.append("missing the control capture")
    else:
        r = falsify(control)
        check("control np-control-xterm.xwd", r["verdict"] == "ADMISSIBLE",
              "-> %s (%.2f%% lit, %d colours)"
              % (r["verdict"], 100 * r["metrics"]["lit_fraction"],
                 r["metrics"]["distinct_colours"]))

    # 4. a real screen capture must be ADMISSIBLE
    real = os.path.join(CORPUS, "np-fresh-root.xwd")
    if os.path.exists(real):
        r = falsify(real)
        check("real capture np-fresh-root.xwd", r["verdict"] == "ADMISSIBLE",
              "-> %s (%.2f%% lit, %d colours)"
              % (r["verdict"], 100 * r["metrics"]["lit_fraction"],
                 r["metrics"]["distinct_colours"]))

    # 5. the round-4 defect, reproduced EXACTLY: a PNG decoded by the
    #    round-4 buggy decoder must be REJECTED by the cross-check, even
    #    though it is MORE colourful than the correct decode
    png = os.path.join(CORPUS, "np-fresh-root.png")
    xwd = os.path.join(CORPUS, "np-fresh-root.xwd")
    if os.path.exists(png) and os.path.exists(xwd):
        r = cross_check(png, xwd)
        check("cross-check real PNG/XWD pair", r["verdict"] == "ADMISSIBLE",
              "-> %s" % r["verdict"])

        bw, bh, brgb, _ = decode_xwd_round4_buggy(xwd)
        try:
            from PIL import Image
            crafted = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   "..", "work", "tmp", "w9-crafted")
            os.makedirs(crafted, exist_ok=True)
            bad = os.path.join(crafted, "round4-buggy-decode.png")
            Image.frombytes("RGB", (bw, bh), brgb).save(bad)
            r2 = cross_check(bad, xwd)
            check("cross-check round-4 buggy decode",
                  r2["verdict"] == "REJECTED",
                  "-> %s (cause %s)" % (r2["verdict"], r2.get("cause")))
            # and the point of the whole exercise: the buggy image is
            # MORE colourful than the correct one, so a colour count
            # alone could never have caught it
            correct_distinct = r["metrics"]["distinct_colours"]
            buggy_distinct = len(Image.frombytes("RGB", (bw, bh), brgb)
                                 .getcolors(maxcolors=1000000))
            check("buggy decode is MORE colourful",
                  buggy_distinct > correct_distinct,
                  "buggy %d colours vs correct %d"
                  % (buggy_distinct, correct_distinct))
        except ImportError:
            lines.append("round-4 buggy decode control   -> SKIP (no Pillow)")
    else:
        failures.append("missing the PNG/XWD pair for the cross-check")

    # 6. the tool must REJECT a hand-made flat capture, and ACCEPT a
    #    hand-made structured one
    try:
        from PIL import Image
        crafted = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "..", "work", "tmp", "w9-crafted")
        os.makedirs(crafted, exist_ok=True)
        flat = os.path.join(crafted, "flat.png")
        Image.new("RGB", (640, 480), (0, 0, 0)).save(flat)
        r = falsify(flat)
        check("crafted all-black PNG", r["verdict"] == "REJECTED",
              "-> %s" % r["verdict"])

        good = os.path.join(crafted, "good.png")
        im = Image.new("RGB", (640, 480), (0, 0, 0))
        for x in range(0, 640, 8):
            for y in range(0, 480, 8):
                im.putpixel((x, y), (255, 255, 255))
        im.save(good)
        r = falsify(good)
        check("crafted structured PNG", r["verdict"] == "ADMISSIBLE",
              "-> %s" % r["verdict"])
    except ImportError:
        lines.append("crafted captures                -> SKIP (no Pillow)")

    # 7. a missing file is an error, never a pass
    r = falsify(os.path.join(CORPUS, "does-not-exist.xwd"))
    check("missing capture", r["verdict"] == "UNREADABLE",
          "-> %s" % r["verdict"])

    print("\n".join(lines))
    if failures:
        print("\nSELF-TEST FAILED:")
        for f in failures:
            print("  FAIL: %s" % f)
        return 1
    print("\nself-test OK: %d checks, all as required" % len(lines))
    return 0


def main(argv):
    if "--self-test" in argv:
        return _selftest()
    as_json = "--json" in argv
    rest = [a for a in argv if not a.startswith("--")]
    if "--cross-check" in argv:
        if len(rest) != 2:
            print("usage: screenshot_falsify.py --cross-check PNG XWD")
            return 2
        receipts = [cross_check(rest[0], rest[1])]
    else:
        if not rest:
            print(__doc__)
            return 2
        receipts = [falsify(p) for p in rest]
    if as_json:
        print(json.dumps(receipts, indent=2, sort_keys=True))
    else:
        for r in receipts:
            print(_fmt(r))
            print("")
    # a run that produced a REJECTED or UNREADABLE capture is a non-zero
    # exit, so a pipeline cannot pass a blank capture through unnoticed
    bad = [r for r in receipts if r["verdict"] in ("REJECTED", "UNREADABLE")]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
