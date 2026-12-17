"""HEX -- IMAGE HELPERS teeth (slice 41)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import image_helpers as ih  # noqa: E402


def image_teeth():
    ok = len(ih.ansi_segments(100, 45)) == 3
    mask = ih.near_color_mask([(255, 255, 255), (250, 250, 250),
                               (0, 0, 0)], (255, 255, 255))
    ok = ok and mask == [True, True, False]
    ok = ok and ih.block_pool([True, False, False, False], 2, 2) == [True]
    chunks = ih.sstv_chunks(20000)
    ok = ok and len(chunks) == 3 and chunks[0]["sync"]
    ok = ok and ih.exact_prefix_switch("flag{", "Incorrect", 2)["switch"]
    ok = ok and not ih.exact_prefix_switch("flag{", "flag{x", 5)["switch"]
    ok = ok and ih.anti_debug_next("clean", "peb_flag") == \
        "debugger_present"
    ok = ok and ih.anti_debug_next("clean", "nothing") == "clean"
    return ok, "image helpers ok"


def register(item):
    item("hex.image.helpers.teeth", "HEX image helpers",
         "ANSI segments, near-color mask, block pool, SSTV chunks, "
         "exact prefix switch, anti-debug state machine", image_teeth)
