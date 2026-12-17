#!/usr/bin/env python3
"""HEX -- IMAGE/ANTI-DEBUG HELPERS (slice 41, 2026-12-17).

Gap batch from CyLab play: ANSI half-block segmented rendering plan
for tiny-text images, near-color hidden-text channel mask + block
pooling, SSTV chunk sync offsets, exact-plaintext prefix mismatch
early switch, Windows anti-debug state machine checklist.
"""
import json
import sys


def ansi_segments(width, height, seg_h=20):
    """Split image into horizontal segments for half-block render."""
    return [{"y0": y, "y1": min(y + seg_h, height), "width": width}
            for y in range(0, height, seg_h)]


def near_color_mask(pixels, bg, tolerance=12):
    """pixels: [(r,g,b)]; mask True where near background color --
    hidden text channel candidates."""
    return [all(abs(c - b) <= tolerance for c, b in zip(px, bg))
            for px in pixels]


def block_pool(mask, width, block=4):
    """Pool mask into blocks; block flagged if any pixel flagged."""
    out = []
    for i in range(0, len(mask), block * width):
        chunk = mask[i:i + block * width]
        for j in range(0, width, block):
            cells = [chunk[r * width + c]
                     for r in range(min(block, len(chunk) // width))
                     for c in range(j, min(j + block, width))]
            out.append(any(cells))
    return out


def sstv_chunks(total_samples, chunk=8000):
    return [{"offset": i, "length": min(chunk, total_samples - i),
             "sync": i == 0}
            for i in range(0, total_samples, chunk)]


def exact_prefix_switch(expected_prefix, got, attempts=0):
    mismatch = not got.startswith(expected_prefix)
    return {"switch": mismatch and attempts >= 2,
            "prefix_match": not mismatch}


ANTI_DEBUG_STATES = ["clean", "debugger_present", "timing_anomaly",
                     "breakpoint_hit", "vm_detected"]


def anti_debug_next(state, signal):
    transitions = {
        ("clean", "peb_flag"): "debugger_present",
        ("clean", "timing"): "timing_anomaly",
        ("debugger_present", "int3"): "breakpoint_hit",
        ("clean", "vm_string"): "vm_detected",
    }
    return transitions.get((state, signal), state)


def main(argv):
    print(json.dumps(ansi_segments(100, 45), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
