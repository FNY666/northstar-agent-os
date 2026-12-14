#!/usr/bin/env python3
"""G4 -- the DISPLAY TOPOLOGY pre-check, before the app is blamed.

THE FAULT THIS TOOL EXISTS FOR
-------------------------------
Round 4 (`notes/round4-notepadpp-gates.md`) recorded three root causes
for a G4 receipt that said "the app rendered black":

    (a) No virtual desktop -> the window is sized 65535x1.
    (b) A stale display-device registry cache pins the resolution to
        1024x768.
    (c) The X11 driver falls back from a 32-bit DEVMODE to a 24-bit
        visual.

Two of the three were ENVIRONMENT, not the application.  P35 says so in
one line:

> "New G4 pre-check: the display topology before blaming the app.  Two
>  of the three root causes here were *environment* (no virtual
>  desktop; a stale registry cache), and the third was a driver
>  fallback.  A G4 receipt that says 'the app rendered black' without
>  recording the display topology, the DEVMODE, and the visual depth
>  is incomplete."

So this tool produces a RECEIPT: what the display topology actually is,
measured, with the SOURCE of every number named.  It does not run the
application and it does not change anything -- a pre-check that mutated
the environment would not be a pre-check.

WHAT IT MEASURES, AND WHERE EACH NUMBER COMES FROM
--------------------------------------------------
1. **The X server's own geometry and depth** (`xdpyinfo`): the screen
   size, the root depth, and the set of visual depths.
2. **Whether an ARGB visual exists** -- because a 32-bit DEVMODE on a
   server with no ARGB visual is silently downgraded to 24 bits
   (cause (c)).  The ALPHA mask is the discriminator, and it is read
   from the server's own answer.
3. **The Wine virtual desktop**, from the prefix's `HKCU`:
   `Software\\Wine\\Explorer\\Desktop` names the desktop and
   `Software\\Wine\\Explorer\\Desktops\\<name>` gives its "WxH" size.
   Their ABSENCE is cause (a): with no virtual desktop the window is
   constrained only by X, and Wine clamps it to 65535.
4. **The Wine display-device registry cache** (`HKLM`): the monitor
   work area (`WINE_DEVPROPKEY_MONITOR_RCWORK`) and the display
   device's own cached mode.  These are cause (b).
5. **The DEVMODE the app would actually see** -- the mode the registry
   cache pins, parsed out of the DEVMODE blob.

THE RULE THAT MAKES THE RECEIPT USEFUL
---------------------------------------
**A resolution claim must name its source, and the registry beats the X
server.**  P37: "Any G4 receipt that reports a resolution must state
whether the value came from the X server or from
`HKLM\\System\\CurrentControlSet\\Enum\\DISPLAY` -- they can differ, and
the registry wins."

So the receipt carries an `authoritative_resolution` and says WHICH
source won.  A pre-check that reports "1280x900" without saying
whether that came from the X server or from a stale registry cache is
the defect, not the fix.

THE VERDICT
-----------
The verdict is about the ENVIRONMENT, never about the application:

  * `READY`      -- the topology is coherent; a later black capture is
                    the application's own doing (or a capture-pipeline
                    fault), NOT the display topology.
  * `SUSPECT`    -- the topology has a known defect (degenerate
                    virtual desktop, a registry cache that disagrees
                    with the X server, a 32-bit DEVMODE with no ARGB
                    visual).  The named cause is listed, so the receipt
                    says WHAT to check before blaming the app.
  * `UNVERIFIED` -- the facts could not be collected (no X display, no
                    prefix).  This is NOT "READY": a pre-check that
                    could not look is not a pre-check that passed.

MEASURED 2026-12-13 on this host
--------------------------------
* The X server at `:99` is 1280x900x24 with BOTH a 24-bit and a
  32-bit visual -- but the 32-bit visual has NO alpha mask
  (`0xff0000, 0xff00, 0xff`), so it is NOT an ARGB visual.  A 32-bit
  DEVMODE on this server is downgraded to 24 bits: cause (c), live.
* The prefix's monitor work area is RECT(0, 0, 1280, 900) while the
  other cached display blob says **1012** -- the registry and the X
  server DISAGREE about the mode, which is exactly cause (b) in the
  state round 4 found.
* The prefix has `Explorer\\Desktop = Default` and
  `Desktops\\Default = 1280x900`, so cause (a) is FIXED in this prefix.
"""
import json
import os
import re
import shutil
import struct
import subprocess
import sys

#: The Wine registry property that holds the monitor's WORK AREA as a
#: 16-byte RECT (left, top, right, bottom), little-endian.
#: WINE_DEVPROPKEY_MONITOR_RCWORK.
#:
#: MEASURED 2026-12-13: this is one of the TWO stale sources round 4
#: documented (notes/round4-notepadpp-gates.md): with the cache pinned
#: to a 1024x768 monitor, the work area was RECT(0,0,1024,768) while
#: the X server said 1280x900, and the registry won.
RCWORK_PROPERTY = "{233a9ef3-afc4-4abd-b564-c32f21f1535b}\\0004"

#: The Wine registry property that holds the display DEVICE's state.
#:
#: MEASURED 2026-12-13: this blob is NOT a documented resolution
#: source.  The first version of this tool read it as a "cached mode"
#: and reported the size "1012x0" -- a HEIGHT OF ZERO, which is not a
#: mode and not a resolution.  An undocumented blob is recorded, with
#: its raw bytes, and NOT interpreted: a number the platform cannot
#: name is not a measurement, and presenting one as a resolution
#: invents the very disagreement the pre-check exists to detect.
DEVICE_STATE_PROPERTY = "{CA085853-16CE-48AA-B114-DE9C72334223}\\0002"

#: The other display-device property.  Recorded, not interpreted, for
#: the same reason as DEVICE_STATE_PROPERTY.
DEVICE_OTHER_PROPERTY = "{CA085853-16CE-48AA-B114-DE9C72334223}\\0001"

#: The DEVMODE blob's own field offsets (Microsoft's DEVMODEW).
DEVMODE_DM_PELSWIDTH = 0x2C       # 44
DEVMODE_DM_PELSHEIGHT = 0x30      # 48
DEVMODE_DM_BITSPERPEL = 0x44      # 68
DEVMODE_DM_DISPLAYFREQUENCY = 0x54   # 84

#: The Wine clamps a window's size to 65535 (dlls/winex11.drv
#: window.c:1317-1318), so a window exactly this wide is a Wine
#: configuration signal, not an application bug.
WINE_MAX_WINDOW_EDGE = 65535


class PrecheckError(RuntimeError):
    """The pre-check could not be performed."""


# --------------------------------------------------------------- helpers

def _run(argv, timeout=120):
    """Run a command.  Returns (rc, stdout, stderr)."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout)
        return r.returncode, (r.stdout or ""), (r.stderr or "")
    except FileNotFoundError:
        return 127, "", "%s: not found" % argv[0]
    except subprocess.TimeoutExpired:
        return 124, "", "%s: timed out after %ds" % (argv[0], timeout)


def _xdpyinfo(display):
    """The X server's own facts about `display`.

    Returns a dict with the screen size, the root depth, the visual
    depths, and whether an ARGB visual exists.  Returns None when the
    display cannot be reached.
    """
    env = dict(os.environ)
    env["DISPLAY"] = display
    r = subprocess.run(["xdpyinfo"], capture_output=True, text=True,
                       timeout=60, env=env)
    if r.returncode != 0:
        return None
    text = r.stdout or ""
    dims = re.search(r"dimensions:\s+(\d+)x(\d+) pixels", text)
    depth = re.search(r"depth of root window:\s+(\d+) planes", text)
    if not dims or not depth:
        return None
    width, height = int(dims.group(1)), int(dims.group(2))
    root_depth = int(depth.group(1))

    # The visuals: a 32-bit visual is only an ARGB visual if it has an
    # ALPHA mask.  This is the discriminator for cause (c): a DEVMODE
    # of 32 bpp on a server with no ARGB visual is silently downgraded.
    visuals = []
    blocks = re.split(r"\n\s*visual:\s*\n", text)
    for blk in blocks[1:]:
        vid = re.search(r"visual id:\s+(0x[0-9a-fA-F]+)", blk)
        vdepth = re.search(r"depth:\s+(\d+) planes", blk)
        if not vid or not vdepth:
            continue
        masks = re.search(r"red, green, blue masks:\s*([0-9a-fA-Fx, ]+)", blk)
        alpha = re.search(r"alpha masks:\s*([0-9a-fA-Fx, ]+)", blk)
        m = masks.group(1).strip() if masks else ""
        a = alpha.group(1).strip() if alpha else ""
        visuals.append({
            "id": vid.group(1),
            "depth": int(vdepth.group(1)),
            "rgb_masks": m,
            # An ARGB visual advertises an alpha mask.  Its ABSENCE is
            # the measurable fact, so it is recorded as a boolean and
            # not inferred from the depth.
            "argb": bool(a) and a.lower() != "none",
        })
    has_argb = any(v["argb"] for v in visuals)
    return {
        "display": display,
        "width": width,
        "height": height,
        "root_depth": root_depth,
        "visual_depths": sorted(set(v["depth"] for v in visuals)),
        "visuals": visuals,
        "has_argb_visual": has_argb,
    }


def _xrandr(display):
    """The X server's current mode, as xrandr reports it."""
    env = dict(os.environ)
    env["DISPLAY"] = display
    r = subprocess.run(["xrandr"], capture_output=True, text=True,
                       timeout=60, env=env)
    if r.returncode != 0:
        return None
    out = (r.stdout or "").splitlines()
    if not out:
        return None
    first = out[0]
    m = re.search(r"current\s+(\d+)x(\d+)", first)
    if not m:
        return None
    return {"width": int(m.group(1)), "height": int(m.group(2)),
            "screen_line": first.strip()}


def parse_reg(text):
    """Parse a Wine .reg file into {key: {name: value}}.

    Values keep their Wine type prefix so a caller can tell a string
    from a hex blob.  The format is the one `wine regedit` writes:

        [Key\\Path] 1234567890
        "Name"="value"
        @=hex(ffff1003):00,01,02

    A key's own value is under the name `@`.
    """
    out = {}
    key = None
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and "]" in line:
            key = line[1:line.index("]")]
            out.setdefault(key, {})
            continue
        if key is None:
            continue
        m = re.match(r'"([^"]+)"=hex\(([0-9a-fA-F]+)\):([0-9a-fA-F,\s]*)',
                     line)
        if m:
            body = m.group(3).strip()
            vals = [int(x, 16) for x in body.split(",") if x.strip()] \
                if body else []
            out[key][m.group(1)] = {"type": "hex",
                                    "declared_type": int(m.group(2), 16),
                                    "bytes": vals}
            continue
        m = re.match(r'@=hex\(([0-9a-fA-F]+)\):([0-9a-fA-F,\s]*)', line)
        if m:
            body = m.group(2).strip()
            vals = [int(x, 16) for x in body.split(",") if x.strip()] \
                if body else []
            out[key]["@"] = {"type": "hex",
                             "declared_type": int(m.group(1), 16),
                             "bytes": vals}
            continue
        m = re.match(r'@=dword:([0-9a-fA-F]+)', line)
        if m:
            out[key]["@"] = {"type": "dword",
                             "value": int(m.group(1), 16)}
            continue
        m = re.match(r'"([^"]+)"="([^"]*)"', line)
        if m:
            out[key][m.group(1)] = {"type": "str", "value": m.group(2)}
            continue
        m = re.match(r'"([^"]+)"=dword:([0-9a-fA-F]+)', line)
        if m:
            out[key][m.group(1)] = {"type": "dword",
                                    "value": int(m.group(2), 16)}
            continue
    return out


def _as_bytes(blob):
    """A list of byte values as a bytes object.  None for a non-blob."""
    if blob is None:
        return None
    if isinstance(blob, (bytes, bytearray)):
        return bytes(blob)
    try:
        return bytes(bytearray(int(b) & 0xFF for b in blob))
    except (TypeError, ValueError):
        return None


def parse_devmode(blob):
    """Parse a DEVMODE blob into the fields the pre-check names.

    `blob` is a list of bytes.  Returns None when the blob is too
    short to hold a DEVMODE at all -- a short blob is NOT a DEVMODE
    with zero fields, and reporting zeros for it would invent a
    measurement.
    """
    raw = _as_bytes(blob)
    if raw is None or len(raw) < DEVMODE_DM_DISPLAYFREQUENCY + 4:
        return None
    dm = {
        "dmPelsWidth": struct.unpack_from("<I", raw,
                                          DEVMODE_DM_PELSWIDTH)[0],
        "dmPelsHeight": struct.unpack_from("<I", raw,
                                           DEVMODE_DM_PELSHEIGHT)[0],
        "dmBitsPerPel": struct.unpack_from("<I", raw,
                                           DEVMODE_DM_BITSPERPEL)[0],
        "dmDisplayFrequency": struct.unpack_from("<I", raw,
                                                 DEVMODE_DM_DISPLAYFREQUENCY)[0],
        "blob_bytes": len(raw),
    }
    # A DEVMODE whose width or height is 0 is not a mode; the size
    # fields are read as they are, and the caller decides.
    dm["degenerate"] = (dm["dmPelsWidth"] == 0 or dm["dmPelsHeight"] == 0)
    return dm


def decode_rect(blob):
    """Decode a 16-byte RECT (left, top, right, bottom)."""
    raw = _as_bytes(blob)
    if raw is None or len(raw) < 16:
        return None
    left, top, right, bottom = struct.unpack_from("<4i", raw, 0)
    return {"left": left, "top": top, "right": right, "bottom": bottom,
            "width": right - left, "height": bottom - top}


def _read_prefix_file(prefix, name):
    """Read one of a Wine prefix's registry files.  None if absent."""
    if not prefix:
        return None
    path = os.path.join(prefix, name)
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def _looks_like_a_registry(text):
    """Does this text look like a Wine .reg file at all?

    A .reg file's lines are either a KEY header (`[Path] timestamp`), a
    comment (`#time=...`), or a VALUE (`"Name"=...`).  Text with
    neither a key header nor a single value assignment is not a
    registry, and parsing it would produce an empty dict -- which is
    indistinguishable from "the key is absent".
    """
    if not text:
        return False
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and "]" in line:
            return True
        if re.match(r'"[^"]+"\s*=', line) or line.startswith("@="):
            return True
    return False


def collect_registry(prefix):
    """The Wine prefix's display-relevant registry facts.

    Everything here is READ from the prefix's own files; nothing is
    written and no wine process is started.

    MEASURED 2026-12-13: a prefix whose registry files are NOT
    registry files (garbage, or truncated) parses to an EMPTY dict,
    which looks exactly like "the Explorer\\Desktop key is absent" --
    so the tool reported cause (a) for a prefix it had not actually
    read.  A pre-check that invents a defect it did not measure is
    worse than one that says "I could not look": the registry files
    are therefore CHECKED for being registry files at all, and a
    prefix that is not readable is reported as unreadable, not as
    unconfigured.
    """
    facts = {"prefix": prefix, "available": False}
    if not prefix or not os.path.isdir(prefix):
        facts["reason"] = "the wine prefix %r does not exist" % prefix
        return facts
    user_text = _read_prefix_file(prefix, "user.reg")
    system_text = _read_prefix_file(prefix, "system.reg")
    if user_text is None or system_text is None:
        facts["reason"] = ("the prefix %r has no %s registry file"
                          % (prefix,
                             "user.reg" if user_text is None
                             else "system.reg"))
        return facts
    if not _looks_like_a_registry(user_text) and \
            not _looks_like_a_registry(system_text):
        facts["reason"] = ("the prefix %r's registry files are not "
                           "registry files, so they were not read"
                           % (prefix,))
        return facts
    user = parse_reg(user_text)
    system = parse_reg(system_text)

    # -- (a) the virtual desktop -------------------------------------
    desktop = None
    for key, vals in user.items():
        if key.replace("\\\\", "\\").endswith(
                "Software\\Wine\\Explorer"):
            v = vals.get("Desktop")
            if v and v.get("type") == "str":
                desktop = v.get("value")
                break
    size = None
    for key, vals in user.items():
        k = key.replace("\\\\", "\\")
        if "Software\\Wine\\Explorer\\Desktops" in k and desktop:
            v = vals.get(desktop)
            if v and v.get("type") == "str":
                size = v.get("value")
                break
    facts["virtual_desktop"] = {
        "desktop_name": desktop,
        "desktop_size": size,
        "configured": bool(desktop and size),
    }
    if size:
        m = re.match(r"(\d+)x(\d+)", str(size))
        if m:
            facts["virtual_desktop"]["width"] = int(m.group(1))
            facts["virtual_desktop"]["height"] = int(m.group(2))

    # -- (b) the display-device registry cache -----------------------
    #
    # MEASURED 2026-12-13: only the WORK AREA (a documented RECT) and
    # the "Current" DEVMODE blob are interpreted as resolutions.  The
    # other display-device blobs are recorded RAW and left alone -- an
    # undocumented blob read as a size produced the nonsense "1012x0".
    rcwork = None
    raw_device_blobs = []
    for key, vals in system.items():
        k = key.replace("\\\\", "\\")
        if "Enum\\DISPLAY" not in k:
            continue
        if k.endswith(RCWORK_PROPERTY):
            blob = vals.get("@", {}).get("bytes")
            if blob and rcwork is None:
                rcwork = decode_rect(blob)
        elif k.endswith(DEVICE_STATE_PROPERTY) or \
                k.endswith(DEVICE_OTHER_PROPERTY):
            blob = vals.get("@", {}).get("bytes")
            if blob:
                raw_device_blobs.append({
                    "property": k[k.rindex("\\") + 1:],
                    "bytes": list(blob),
                    "interpreted": False,
                })
    facts["registry_cache"] = {
        "monitor_work_area": rcwork,
        "uninterpreted_device_blobs": raw_device_blobs,
        "devmode": None,
    }
    # The DEVMODE blob itself, when the prefix carries one.
    for key, vals in system.items():
        k = key.replace("\\\\", "\\")
        if "Control\\Video" not in k:
            continue
        blob = vals.get("Current", {}).get("bytes")
        if blob:
            facts["registry_cache"]["devmode"] = parse_devmode(blob)
            facts["registry_cache"]["devmode_source_key"] = k
            break
    facts["available"] = True
    return facts


def _geometry_is_degenerate(width, height):
    """A window this wide is Wine's clamp, not the application's."""
    return width >= WINE_MAX_WINDOW_EDGE or height <= 1


def precheck(display=None, prefix=None):
    """Run the display-topology pre-check.  Returns the receipt.

    The receipt names the SOURCE of every number, and the verdict is
    about the ENVIRONMENT.
    """
    receipt = {
        "tool": "g4.display_topology_precheck",
        "version": 1,
        "display": display or os.environ.get("DISPLAY") or "",
        "prefix": prefix,
        "ok": False,
        "verdict": "UNVERIFIED",
        "reasons": [],
        "suspects": [],
        "facts": {},
    }
    if not receipt["display"]:
        receipt["reasons"].append(
            "no DISPLAY was named, so the X server could not be asked "
            "what the screen actually is")
        return receipt

    x = _xdpyinfo(receipt["display"])
    if x is None:
        receipt["reasons"].append(
            "the X server on %s could not be reached, so the display "
            "topology is unknown" % receipt["display"])
        return receipt
    receipt["facts"]["x_server"] = x
    receipt["facts"]["xrandr"] = _xrandr(receipt["display"])

    reg = collect_registry(prefix)
    receipt["facts"]["wine_registry"] = reg
    if not reg.get("available"):
        receipt["reasons"].append(
            "the wine prefix %r could not be read, so the virtual "
            "desktop and the display-device cache are unknown"
            % (prefix,))
        # The X half is still a real measurement, so the receipt keeps
        # it and the verdict stays UNVERIFIED -- not READY.
        return receipt

    vd = reg["virtual_desktop"]
    cache = reg["registry_cache"]

    # -- cause (a): no virtual desktop -------------------------------
    if not vd.get("configured"):
        receipt["suspects"].append({
            "cause": "no-virtual-desktop",
            "detail": "HKCU\\Software\\Wine\\Explorer\\Desktop is %s and "
                      "no 'WxH' size is set for it, so Wine creates NO "
                      "virtual desktop and the window is constrained "
                      "only by X -- and Wine clamps a window's edge to "
                      "%d"
                      % (vd.get("desktop_name") or "absent",
                         WINE_MAX_WINDOW_EDGE),
            "check": "HKCU\\Software\\Wine\\Explorer\\Desktop",
        })
    else:
        w, h = vd.get("width"), vd.get("height")
        if w and h and _geometry_is_degenerate(w, h):
            receipt["suspects"].append({
                "cause": "degenerate-virtual-desktop",
                "detail": "the virtual desktop is %dx%d, which is the "
                          "Wine clamp, not an application size"
                          % (w, h),
                "check": "HKCU\\Software\\Wine\\Explorer\\Desktops\\%s"
                         % vd.get("desktop_name"),
            })

    # -- cause (b): the registry cache beats the X server -------------
    x_w = x["width"]
    x_h = x["height"]
    work = cache.get("monitor_work_area")
    devmode = cache.get("devmode")
    # The registry's resolution comes from the two DOCUMENTED sources:
    # the monitor work area, and the DEVMODE the cache pins.  The
    # DEVMODE wins over the work area, because the work area is the
    # MONITOR's rectangle while the DEVMODE is the MODE.
    reg_w = reg_h = None
    reg_source = None
    if devmode and devmode.get("dmPelsWidth"):
        reg_w = devmode["dmPelsWidth"]
        reg_h = devmode["dmPelsHeight"]
        reg_source = ("the DEVMODE cached in "
                      "HKLM\\System\\CurrentControlSet\\Control\\Video")
    elif work and work.get("width"):
        reg_w = work["width"]
        reg_h = work["height"]
        reg_source = ("the monitor work area in "
                      "HKLM\\System\\CurrentControlSet\\Enum\\DISPLAY")
    receipt["facts"]["registry_resolution"] = {"width": reg_w,
                                                "height": reg_h,
                                                "source": reg_source}
    receipt["facts"]["x_resolution"] = {"width": x_w, "height": x_h,
                                        "source": "the X server"}
    if reg_w and x_w and (reg_w != x_w or reg_h != x_h):
        receipt["suspects"].append({
            "cause": "registry-cache-disagrees-with-the-x-server",
            "detail": "%s says %dx%d while the X server says %dx%d; "
                      "the registry wins, so the application sees %dx%d"
                      % (reg_source or "the registry's display cache",
                         reg_w, reg_h, x_w, x_h, reg_w, reg_h),
            "check": "HKLM\\System\\CurrentControlSet\\Enum\\DISPLAY",
        })
    # The authoritative resolution, with its SOURCE named.  P37.
    if reg_w and x_w:
        receipt["facts"]["authoritative_resolution"] = {
            "width": reg_w, "height": reg_h,
            "source": "the registry (it beats the X server)",
        }
    else:
        receipt["facts"]["authoritative_resolution"] = {
            "width": x_w, "height": x_h,
            "source": "the X server (no registry cache was found)",
        }
    if devmode:
        receipt["facts"]["devmode"] = devmode

    # -- cause (c): a 32-bit DEVMODE with no ARGB visual ------------
    devmode_bpp = devmode.get("dmBitsPerPel") if devmode else None
    if devmode_bpp is None and cache.get("device_cached_mode"):
        # No DEVMODE blob in the prefix: the cached mode's own bit
        # depth is not stored in that blob, so it is NOT guessed.
        pass
    if devmode_bpp == 32 and not x["has_argb_visual"]:
        receipt["suspects"].append({
            "cause": "32-bit-devmode-without-an-argb-visual",
            "detail": "the DEVMODE says dmBitsPerPel=32 but the X "
                      "server has no ARGB visual (its 32-bit visual has "
                      "no alpha mask), so the X11 driver falls back to "
                      "the %d-bit visual"
                      % x["root_depth"],
            "check": "the X server's visual masks",
        })

    # -- the verdict --------------------------------------------------
    if receipt["suspects"]:
        receipt["verdict"] = "SUSPECT"
        receipt["reasons"] = [
            "the display topology has %d known defect(s); a later "
            "capture of this app cannot be read as the app's fault "
            "until they are cleared: %s"
            % (len(receipt["suspects"]),
               ", ".join(sorted(set(s["cause"] for s in
                                    receipt["suspects"]))))]
    else:
        receipt["verdict"] = "READY"
        receipt["reasons"] = [
            "the display topology is coherent: the X server is %dx%d at "
            "%d bits with %s, the virtual desktop is %s, and the "
            "registry cache agrees with the X server"
            % (x_w, x_h, x["root_depth"],
               ("an ARGB visual" if x["has_argb_visual"]
                else "NO ARGB visual"),
               (vd.get("desktop_size") if vd.get("configured")
                else "NOT CONFIGURED"))]
    receipt["ok"] = receipt["verdict"] != "UNVERIFIED"
    return receipt


def _fmt(receipt):
    """A human-readable receipt."""
    out = []
    x = receipt["facts"].get("x_server")
    reg = receipt["facts"].get("wine_registry") or {}
    vd = reg.get("virtual_desktop") or {}
    out.append("DISPLAY TOPOLOGY PRE-CHECK  %s" % receipt["verdict"])
    out.append("  display: %s" % (receipt["display"] or "(none)"))
    if x:
        out.append("  x server: %dx%d, root depth %d, visual depths %s, "
                   "ARGB visual: %s"
                   % (x["width"], x["height"], x["root_depth"],
                      x["visual_depths"],
                      "yes" if x["has_argb_visual"] else "NO"))
    if reg.get("available"):
        out.append("  virtual desktop: %s (name %s)"
                   % (vd.get("desktop_size") or "NOT CONFIGURED",
                      vd.get("desktop_name") or "-"))
        cache = reg.get("registry_cache") or {}
        work = cache.get("monitor_work_area")
        out.append("  registry work area: %s"
                   % ("%dx%d" % (work["width"], work["height"])
                      if work else "(none)"))
        raw = cache.get("uninterpreted_device_blobs") or []
        out.append("  uninterpreted device blobs: %d (recorded raw, not "
                   "read as a resolution)" % len(raw))
        dm = cache.get("devmode")
        out.append("  DEVMODE: %s"
                   % ("%dx%d @ %d bpp" % (dm["dmPelsWidth"],
                                           dm["dmPelsHeight"],
                                           dm["dmBitsPerPel"])
                      if dm else "(none in the prefix)"))
    auth = receipt["facts"].get("authoritative_resolution")
    if auth:
        out.append("  authoritative resolution: %dx%d from %s"
                   % (auth["width"], auth["height"], auth["source"]))
    for s in receipt["suspects"]:
        out.append("  SUSPECT [%s] %s" % (s["cause"], s["detail"]))
        out.append("      check: %s" % s["check"])
    for r in receipt["reasons"]:
        out.append("  %s" % r)
    return "\n".join(out)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    display = None
    prefix = None
    out_json = False
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--display" and i + 1 < len(argv):
            display = argv[i + 1]
            i += 2
        elif a == "--prefix" and i + 1 < len(argv):
            prefix = argv[i + 1]
            i += 2
        elif a == "--json":
            out_json = True
            i += 1
        else:
            print(__doc__.strip().splitlines()[0], file=sys.stderr)
            print("usage: display_topology_precheck.py [--display :N] "
                  "[--prefix DIR] [--json]", file=sys.stderr)
            return 2
    receipt = precheck(display=display, prefix=prefix)
    if out_json:
        print(json.dumps(receipt, indent=2, sort_keys=True))
    else:
        print(_fmt(receipt))
    # The exit code says whether the topology was MEASURED, not whether
    # it was clean: a SUSPECT topology is a successful pre-check.
    return 0 if receipt["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
