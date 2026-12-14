# Round 4 — Notepad++ (ARM64 build) through G0–G4

**Date:** 2026-12-02 → 2026-12-03 (round 4)
**Target:** Notepad++ v8.9.9.1 — **ARM64 (aarch64) Windows build**, run under a
locally built native aarch64 Wine.
**Authorization basis:** OPEN-SOURCE-RELEASE. Notepad++ is GPL-3.0; the ARM64 binary is
the vendor's own published build (upstream ships `npp.8.9.9.1.arm64.portable.zip`).
No live service, no third-party software, no traffic to any server.

This is the round's **negative-control-plus** sample: the sample-pack lists it as a
desktop target and the pack itself says "最后更新 2023-05，目标 SDK 老" about the Android
one. Here the interesting part was the *toolchain*, not the app.

---

## G0 — intake / authority

```
$ file npp-arm64/notepad++.exe
PE32+ executable (console) x86-64, for MS Windows, 20 sections   <- the ARM64 build
```
The ARM64 build is a genuine PE32+ with ARM64EC machine type; see G1.

The Wine used to run it had to be **built from source for aarch64 with X11 support**;
the round-3 `--without-x` build had no `winex11.drv` at all and died with
`wine: graphics driver is missing`. Rebuilding with X gave
`dlls/winex11.drv/Makefile.in: MODULE = winex11.drv / UNIXLIB = winex11.so` — i.e. the
installed unix library *is* the driver, which is why the build must be configured with X.

**The Wine prefix in this environment is WoW64=off / ARM64-only.** A win64 PE
(`x86_64-w64-mingw32-gcc` output) therefore cannot run at all:

```
$ wine /path/to/win64.exe
wine: failed to load .../aarch64-windows/ntdll.dll error c00000bb
```
`error c00000bb` = `STATUS_INVALID_IMAGE_FORMAT`. **This is the G0 gate that decides
which foreign binaries this host may execute at all**, and it is a property of the
*prefix*, not of the sample.

---

## G1 — file-format identification

```
PE32+ executable (GUI) ARM64EC, for MS Windows
sections: .text .rdata .data .rsrc .reloc ...
machine: 0xA641 (ARM64EC)
subsystem: 2 (GUI)
```

---

## G2 — static triage

Strings confirm the upstream product (title, "Notepad++", the plugin system, the
Unicode/encoding tables). Nothing anomalous was reported: this is a legitimate release
build, and **G2 finding for this sample is "nothing to report"** — recorded as a
negative result, not omitted.

---

## G3 — decompilation

Not run as a gate: this sample's purpose in the round was the *runtime*, and the
platform's G3 (Ghidra/decompile MCP) was exercised in round 3 on other samples
(`notes/tool-validation-decompile-mcp.md`, `notes/tool-validation-ghidra-mcp.md`).

---

## G4 — dynamic

### What was measured, exactly

The Notepad++ ARM64 build was launched under the locally built aarch64 Wine with an X11
driver, given a file to open, and driven with synthetic keyboard input.

**Result: the behavioural evidence chain is complete.**

1. The app opens the target file — the window title shows the file's path.
2. Synthetic keystrokes (`xdotool type --delay 120 'G4PROOF-ARM64-89371'`) are received
   by the editor.
3. `ctrl+s` is delivered.
4. **The typed marker is on disk**, in the target file:

```
$ cat g4_target.txt
DIVA is not the target here.
This file was opened by an ARM64 Notepad++ under native aarch64 Wine.
G4PROOF-ARM64-89371
```

Reproduced twice: once on a synthetic `:99` Xvnc and once on the real XFCE display `:1`.
The file-on-disk check is the *primary* G4 evidence, because it does not depend on
rendering at all.

### What was NOT measured

**The screenshot form of G4 fails: the client area is solid black.** The window frame
renders; the client area never paints. The root capture shows only the window's left
border (52 grey pixels per row) on a 65535×1 or 1280×900 canvas.

### The three root causes, found by reading the Wine source

Each was a *measured* cause, not a guess.

**(a) No virtual desktop → the window is sized 65535×1.**

```
programs/explorer/desktop.c:870  get_default_desktop_name()
    reads HKCU\Software\Wine\Explorer  value "Desktop"   (a NAME)
programs/explorer/desktop.c:893  get_default_desktop_size()
    reads HKCU\Software\Wine\Explorer\Desktops\<name>    ("1280x900")
programs/explorer/desktop.c:1225-1263  manage_desktop()
    if (name && width && height)
        CreateDesktopW(name, NULL, &devmode{width,height}, DF_WINE_VIRTUAL_DESKTOP, …)
```

If `Explorer\Desktop` is absent, `get_default_desktop_name()` returns NULL, **no virtual
desktop is created**, `manage_desktop()` skips `CreateDesktopW`, and the app's window is
constrained only by X. `programs/winecfg/x11drvdlg.c:54-55` writes **both** keys:

```c
set_reg_key(config_key, L"Explorer\\Desktops", L"Default", buf);   /* "WxH" */
set_reg_key(config_key, L"Explorer",        L"Desktop",  "Default");
```

We had set only the first. The fix:

```
reg add HKCU\Software\Wine\Explorer /v Desktop /t REG_SZ /d Default /f
reg add HKCU\Software\Wine\Explorer\Desktops /v Default /t REG_SZ /d 1280x900 /f
```
After which the geometry became a correct 1280×900 (resp. 1280×800 on the real screen).
The 65535×1 shape itself comes from `dlls/winex11.drv/window.c:1317-1318`, which clamps
the window size to 65535.

**(b) A stale display-device registry cache pins the resolution to 1024×768.**

```
dlls/win32u/sysparams.c:167   static struct monitor virtual_monitor =
                                  { .rc_work.right = 1024, .rc_work.bottom = 768 }
dlls/win32u/sysparams.c:2085  default_update_display_devices()
                                  falls back to modes[2] = 1024x768
dlls/win32u/sysparams.c:2294  if (!force && !update_display_cache_from_registry(serial))
                                  force = TRUE;        <-- the REGISTRY CACHE WINS
dlls/win32u/sysparams.c:454-484  write_source_mode / read_source_mode
                                  store the DEVMODE as a REG_BINARY blob from dmFields
                                  (148 bytes) under Current / Registry / Physical
dlls/win32u/sysparams.c:1989-2003  update_display_cache_from_registry()
                                  enumerates HKLM\System\CurrentControlSet\Enum\PCI
                                  (gpus) and …\Enum\DISPLAY (monitors);
                                  the monitor's work area is
                                  Properties\{233a9ef3-afc4-4abd-b564-c32f21f1535b}\0004
                                  (WINE_DEVPROPKEY_MONITOR_RCWORK) as a 16-byte RECT
```

The fix is to delete the stale keys and restart the wineserver:

```
reg delete "HKLM\System\CurrentControlSet\Hardware Profiles\Current\System\CurrentControlSet\Control\Video" /f
reg delete "HKLM\System\CurrentControlSet\Enum\DISPLAY" /f
reg delete "HKLM\System\CurrentControlSet\Control\Video" /f
reg delete "HKLM\HARDWARE\DEVICEMAP\VIDEO" /f
pkill -f wineserver
```
**Without this, the virtual-desktop fix alone still renders at 1024×768.**

**(c) The X11 driver falls back from 32-bit to 24-bit.**

```
dlls/winex11.drv/x11drv_main.c:583-595
    if (default_visual.depth) {
        if (default_visual.depth == 32 && argb_visual.visual) default_visual = argb_visual;
        …
    }
    if (!default_visual.visual) {
        default_visual.depth = DefaultDepth(display, screen);    /* 24 */
    }
dlls/winex11.drv/x11drv_main.c:648
    screen_bpp = pixmap_formats[default_visual.depth]->bits_per_pixel;
```

Our DEVMODE says `dmBitsPerPel=32`; the X servers we had (Xvnc 24-bit, and the real
XFCE display, 24-bit) have **no ARGB visual**, so Wine silently uses the 24-bit visual
while the window is a 32-bit surface. An Xvnc started with `-depth 32` did not give the
ARGB visual either (the root depth stayed 24).

### The screenshot pipeline is *not* at fault — proven with a control

The control matters more than the cause: an ordinary X client (`xterm`) rendered into the
**same** capture pipeline produced **172,456 non-black pixels**. So a black capture of a
Wine window is not a capture-pipeline failure — it is a Wine-side rendering problem.

---

## The retraction this round forced

The round-4 XWD→PNG decoder was **wrong**, and it had manufactured evidence.

The XWD format: a 100-byte header of 25 big-endian `u32` fields, then `ncolors` 12-byte
colour entries, then the pixels. Two rules the first decoder got wrong:

* **the pixel data's endianness follows the header's `byte_order` field**
  (0 = LSBFirst, 1 = MSBFirst) — the *header fields* are always big-endian;
* the channel bit positions come from `rmask` / `gmask` / `bmask`.

The old decoder unpacked pixels big-endian and hard-coded `0xFF0000 = red`. Applied to a
**completely black** framebuffer it produced a *plausible-looking photograph of a chair*.

**This retracted an earlier round-4 claim that the Notepad++ splash screen rendered.**
The framebuffer was black from the start.

The corrected decoder (`work/samples/round4/notepadpp/xwd2png.py`) honours `byte_order`
and the masks, and its `__main__` block prints the **distinct colour count** and the top
colours — the cheapest possible falsifier for "this capture is blank".

---

## Platform updates proposed from this sample

1. **G4 must accept behavioural evidence as primary and screenshots as secondary.**
   "The typed text landed in the file" is stronger evidence than "the window looks right",
   and it does not depend on the renderer. The platform's G4 output should say which
   form it has.
2. **New G4 sub-gate: a screenshot must pass a falsification check before it is
   admissible as evidence.** Minimum: distinct-colour count, non-black pixel count, and
   the bounding box of non-black pixels. A capture that is 100% one colour is not
   evidence of anything — and a *wrong decoder* can manufacture a colourful picture out
   of it.
3. **Every image format the platform decodes must have its byte order and channel masks
   read from the file, never assumed.** XWD's `byte_order` and `rmask/gmask/bmask` are the
   exact fields that were ignored. The general rule: *a decoder that ignores the file's
   own header fields will produce plausible output for any input*.
4. **New G4 pre-check: the display topology before blaming the app.** Two of the three
   root causes here were *environment* (no virtual desktop; a stale registry cache), and
   the third was a driver fallback. A G4 receipt that says "the app rendered black"
   without recording the display topology, the DEVMODE, and the visual depth is
   incomplete.
5. **A 65535×1 window is a Wine configuration signal, not an application bug.** The
   platform should have a rule: if the window geometry is degenerate, check
   `HKCU\Software\Wine\Explorer\Desktop` first.
6. **A stale display-device cache beats the real screen size.** Any G4 receipt that
   reports a resolution should state whether the value came from the X server or from
   `HKLM\System\CurrentControlSet\Enum\DISPLAY` — they can differ, and the registry
   wins.
