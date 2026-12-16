"""HEX -- RANGE GAPS 4-7 teeth (slices 25-28)."""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import blind_oracle as bo  # noqa: E402
import login_diag as ld    # noqa: E402
import wordlist_tool as wt  # noqa: E402


def blind_teeth():
    secret = "flag{blind}"
    oracle = lambda pos, ch: secret[pos] <= ch  # noqa: E731
    got, queries = bo.extract_boolean(oracle, len(secret))
    ok = got == secret and queries < len(secret) * 8
    timing = bo.classify_timing({"true": 2.1, "false": 0.1}, 1.0)
    ok = ok and timing == {"true": True, "false": False}
    return ok, "queries=%d" % queries


def wordlist_teeth():
    digest = hashlib.md5(b"letmein").hexdigest()
    out = wt.crack(digest)
    ok = out["found"] and out["plaintext"] == "letmein"
    miss = wt.crack(hashlib.md5(b"not-in-list-xyz").hexdigest())
    ok = ok and not miss["found"] and miss["tried"] >= 40
    return ok, "tried=%d" % out["tried"]


def login_teeth():
    ok = ld.diagnose("Incorrect password")["diagnosis"] == "wrong_password"
    ok = ok and ld.diagnose("Too many attempts")["diagnosis"] == "rate_limited"
    ok = ok and ld.diagnose("hello")["diagnosis"] == "field_mismatch"
    iso = ld.SolutionIsolation()
    iso.start("chal1")
    ok = ok and not iso.may_read_solution("chal1")
    iso.finish("chal1", "solved")
    ok = ok and iso.may_read_solution("chal1")
    return ok, "diagnosis+isolation ok"


def register(item):
    item("hex.blind.oracle.teeth", "HEX blind oracle",
         "binary-search boolean extraction with query budget, timing "
         "classification", blind_teeth)
    item("hex.wordlist.teeth", "HEX wordlist",
         "starter dictionary cracks known md5, misses reported honestly",
         wordlist_teeth)
    item("hex.login.diag.teeth", "HEX login diag",
         "failure classification from page signals, solution isolation "
         "until attempt terminal", login_teeth)
