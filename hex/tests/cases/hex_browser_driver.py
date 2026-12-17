"""HEX -- BROWSER DRIVER teeth (slice 39)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import browser_driver as bd  # noqa: E402


def driver_teeth():
    steps = bd.plan("c1")
    ok = [s["kind"] for s in steps] == [
        "read_challenge", "start_instance", "probe"]
    ok = ok and bd.validate_result(
        steps[0], {"title": "t", "description": "d"})["valid"]
    ok = ok and not bd.validate_result(steps[0], {"title": "t"})["valid"]
    try:
        bd.plan("c1", flag="flag{x}", human_confirmed=False)
        ok = False
    except ValueError:
        pass
    steps = bd.plan("c1", flag="flag{x}", human_confirmed=True)
    ok = ok and steps[-1]["kind"] == "submit_flag"
    ok = ok and "flag{x}" not in str(steps)  # only hash travels
    return ok, "steps=%d" % len(steps)


def register(item):
    item("hex.browser.driver.teeth", "HEX browser driver",
         "pipeline instruction packets, evidence shape validation, "
         "submit gated, flag hash only", driver_teeth)
