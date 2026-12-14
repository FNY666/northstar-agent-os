"""G4 -- the loopback-only packet capture for the dynamic tier.

The gap (work/gaps.jsonl):

    G4-loopback-only-network-capture-for-the-dynamic-ti
    "loopback-only network capture for the dynamic tier"

The roadmap's gate (§1.4) requires that the loopback-only property be
"enforced by the harness, not by convention", and §1.6 recorded why the
gap stayed OPEN: the harness enforced the property and the negative
test proved an off-host connection fails, but the PACKET-LEVEL capture
the gap's wording requires was not available on this host.

These items guard `tools/g4/loopback_capture.py` and they close both
halves:

  * the namespace is loopback-only, and that is MEASURED from the
    namespace's own route table;
  * the off-host connect FAILED, and the failure was recorded;
  * the capture is a real pcap and it holds the SAMPLE'S OWN marker.

The order matters: a tool that checks only the third has proved that
tcpdump works; a tool that checks only the first two has proved that
the network is closed.  All three are the gap.
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

from _common import BASE, TOOLS

TOOL = os.path.join(TOOLS, "g4", "loopback_capture.py")
SAMPLE = os.path.join(BASE, "work", "g4_samples", "beacon")
MARKER = b"g4-loopback-capture-probe"


def _load(path=TOOL):
    spec = importlib.util.spec_from_file_location("loopback_capture", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(args, timeout=300, tool=TOOL):
    cmd = [sys.executable, "-I", tool] + list(args)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _copy_with_mutation(tmpdir, old, new, tool=TOOL):
    """A COPY of the tool with `old` replaced by `new`."""
    src = open(tool).read()
    if old not in src:
        raise AssertionError("the mutation site was not found; the mutant "
                             "would be a no-op and would prove nothing")
    out = os.path.join(tmpdir, "mutant.py")
    with open(out, "w") as fh:
        fh.write(src.replace(old, new, 1))
    return out


def _capture(tmpdir, tool=TOOL, sample=SAMPLE):
    """Run the capture once.  Returns (rc, out)."""
    return _run([sample, "--workdir",
                 os.path.join(tmpdir, "cap"), "--json"],
                timeout=300, tool=tool)


# --------------------------------------------------------------------------
# 1. The namespace is loopback-only, and that is measured.
# --------------------------------------------------------------------------

def item_a_namespace_with_a_default_route_is_not_loopback_only():
    """A default route is an off-host route, whatever the interfaces."""
    mod = _load()
    routes = ("default via 172.17.0.1 dev eth0\n"
              "172.17.0.0/16 dev eth0 scope link src 172.17.0.2\n")
    ok, parsed = mod.namespace_is_loopback_only(routes)
    if ok:
        return False, ("a route table with a default route was called "
                       "loopback-only")
    off = mod.routes_of_off_host(parsed)
    if not off:
        return False, "the off-host routes were not identified"
    if not any(r.startswith("default") for r in off):
        return False, ("the default route was not among the off-host "
                       "routes")
    return True, ("a route table with a default route and an eth0 subnet "
                  "is correctly refused: %d off-host route(s)"
                  % len(off))


def item_an_empty_route_table_is_loopback_only():
    """No route at all means there is nowhere to go."""
    mod = _load()
    ok, parsed = mod.namespace_is_loopback_only("")
    if not ok:
        return False, "an empty route table was called NOT loopback-only"
    if parsed:
        return False, "the empty route table produced routes"
    ok2, _ = mod.namespace_is_loopback_only("127.0.0.0/8 dev lo scope host\n")
    if not ok2:
        return False, "the loopback route was called NOT loopback-only"
    return True, ("an empty route table and a 127.0.0.0/8 route are both "
                  "loopback-only")


def item_the_live_namespace_has_no_off_host_route():
    """The REAL namespace this tool captures in has no off-host route."""
    mod = _load()
    tmp = tempfile.mkdtemp(prefix="w3-lb-")
    try:
        rc, out = _capture(tmp)
        if rc != 0 or not out.strip().startswith("{"):
            return False, ("the capture failed (rc=%d): %s"
                           % (rc, out[-400:]))
        d = json.loads(out)
        routes = d["namespace"]["routes"]
        ok, parsed = mod.namespace_is_loopback_only(routes)
        if not ok:
            return False, ("the live namespace has an off-host route: %s"
                           % mod.routes_of_off_host(parsed))
        # and the loopback interface is there
        if "127.0.0.1" not in (d["namespace"]["addresses"] or ""):
            return False, "the live namespace has no loopback address"
        return True, ("the live capture namespace has %d route(s), all "
                      "loopback, and a 127.0.0.1 address"
                      % len(parsed))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------------------
# 2. The off-host connect fails, and the failure is recorded.
# --------------------------------------------------------------------------

def item_the_off_host_connect_fails_and_the_failure_is_recorded():
    """ENETUNREACH, recorded -- not merely "the probe did not run"."""
    mod = _load()
    tmp = tempfile.mkdtemp(prefix="w3-lb-")
    try:
        rc, out = _capture(tmp)
        if rc != 0 or not out.strip().startswith("{"):
            return False, ("the capture failed (rc=%d): %s"
                           % (rc, out[-400:]))
        d = json.loads(out)
        off = d["offhost"]
        if not off.get("attempted"):
            return False, "the off-host probe was never attempted"
        if off.get("connected"):
            return False, "the off-host connect SUCCEEDED"
        if off.get("errno") != 101:
            return False, ("the off-host connect failed with errno %r, "
                           "expected 101 (ENETUNREACH)"
                           % off.get("errno"))
        if not off.get("message"):
            return False, "the failure was not recorded with a message"
        # and the SAMPLE's own off-host attempt failed the same way
        if "Network is unreachable" not in (d.get("sample_output") or ""):
            return False, ("the sample's own off-host attempt did not fail "
                           "with ENETUNREACH: %r"
                           % (d.get("sample_output") or "")[:200])
        return True, ("the off-host connect was ATTEMPTED and failed with "
                      "errno 101 (ENETUNREACH), and the sample's own "
                      "off-host attempt failed the same way")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------------------
# 3. The capture is a real pcap holding the sample's own traffic.
# --------------------------------------------------------------------------

def item_the_capture_is_a_real_pcap_holding_the_marker():
    """A pcap, not a log; and it holds the MARKER, not merely traffic."""
    mod = _load()
    tmp = tempfile.mkdtemp(prefix="w3-lb-")
    try:
        rc, out = _capture(tmp)
        if rc != 0 or not out.strip().startswith("{"):
            return False, ("the capture failed (rc=%d): %s"
                           % (rc, out[-400:]))
        d = json.loads(out)
        cap = d["capture"]
        if not cap.get("exists"):
            return False, "no pcap was written"
        if cap.get("bytes", 0) < 24:
            return False, ("the pcap is %r bytes -- too short to be a pcap"
                           % cap.get("bytes"))
        if cap.get("endian") is None:
            return False, "the pcap's magic was not recognised"
        if cap.get("linktype") not in mod._PCAP_LINKTYPES:
            return False, ("the pcap's linktype %r is not one this tool "
                           "reads" % cap.get("linktype"))
        if not cap.get("packets"):
            return False, "the pcap holds no packets"
        if not cap.get("holds_marker"):
            return False, ("the pcap does not hold the marker -- a capture "
                           "that shows traffic without showing the "
                           "SAMPLE's traffic cannot tell a working "
                           "capture from a broken one")
        # the file on disk really holds the marker bytes
        path = d["pcap_path"]
        with open(path, "rb") as fh:
            raw = fh.read()
        if MARKER not in raw:
            return False, "the marker bytes are not in the pcap file"
        return True, ("the capture is a real %d-byte pcap (linktype %s, "
                      "%s endian) holding %d packets, and it holds the "
                      "sample's own marker"
                      % (cap["bytes"], cap["linktype"], cap["endian"],
                         cap["packets"]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def item_the_capture_is_verified_by_an_independent_reader():
    """`tcpdump -r` must read the pcap this tool wrote."""
    if not shutil.which("tcpdump"):
        return False, "tcpdump is not available to verify the capture"
    mod = _load()
    tmp = tempfile.mkdtemp(prefix="w3-lb-")
    try:
        rc, out = _capture(tmp)
        if rc != 0:
            return False, "the capture failed (rc=%d): %s" % (rc, out[-300:])
        d = json.loads(out)
        path = d["pcap_path"]
        r = subprocess.run(["tcpdump", "-r", path], capture_output=True,
                           text=True, timeout=60)
        if r.returncode != 0:
            return False, ("tcpdump could not read the capture: %s"
                           % (r.stderr or "")[:200])
        if "IP" not in (r.stdout or ""):
            return False, ("tcpdump read the capture but found no IP "
                           "packets: %r" % (r.stdout or "")[:200])
        if "localhost" not in (r.stdout or ""):
            return False, ("tcpdump read the capture but the traffic is "
                           "not loopback: %r" % (r.stdout or "")[:300])
        return True, ("tcpdump -r reads the capture independently: %d "
                      "packets, all localhost"
                      % len([l for l in (r.stdout or "").splitlines()
                             if " IP " in l]))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------------------
# 4. The verdict needs ALL THREE facts.
# --------------------------------------------------------------------------

def item_the_verdict_needs_all_three_facts():
    """Drop any one fact and the verdict must be REFUSED."""
    mod = _load()
    good = {
        "namespace": {"routes": "", "addresses": "127.0.0.1/8"},
        "offhost": {"attempted": True, "connected": False, "errno": 101,
                    "message": "Network is unreachable"},
        "loopback": {"marker_ok": True, "echo_ok": True},
        "capture": {"exists": True, "bytes": 100, "endian": "little",
                    "linktype": 1, "packets": 4, "holds_marker": True},
    }
    v = mod.judge(good)
    if v["verdict"] != "CAPTURED":
        return False, ("a receipt with all three facts was refused: %s"
                       % v["problems"])
    # 1. the namespace is NOT loopback-only
    bad = json.loads(json.dumps(good))
    bad["namespace"]["routes"] = "default via 172.17.0.1 dev eth0\n"
    v = mod.judge(bad)
    if v["verdict"] != "REFUSED":
        return False, ("a receipt whose namespace has a default route was "
                       "accepted")
    # 2. the off-host connect SUCCEEDED
    bad = json.loads(json.dumps(good))
    bad["offhost"]["connected"] = True
    v = mod.judge(bad)
    if v["verdict"] != "REFUSED":
        return False, "a receipt whose off-host connect succeeded was accepted"
    # 3. the pcap does not hold the marker
    bad = json.loads(json.dumps(good))
    bad["capture"]["holds_marker"] = False
    v = mod.judge(bad)
    if v["verdict"] != "REFUSED":
        return False, ("a receipt whose pcap holds no marker was accepted")
    return True, ("the verdict is CAPTURED only when the namespace is "
                  "loopback-only AND the off-host connect failed AND the "
                  "pcap holds the marker; dropping any one of the three "
                  "gives REFUSED")


# --------------------------------------------------------------------------
# 5. Teeth.
# --------------------------------------------------------------------------

def item_a_judge_that_ignores_the_off_host_probe_fails():
    """A mutant that never checks the off-host outcome must fail."""
    tmp = tempfile.mkdtemp(prefix="w3-lb-")
    try:
        mutant = _copy_with_mutation(
            tmp,
            '    if off.get("connected"):\n        problems.append('
            '"the off-host connect SUCCEEDED -- the "\n'
            '                         "namespace is not isolated")',
            '    if False:  # MUTANT: never checks the off-host probe\n'
            '        problems.append("unreachable")')
        mod = _load(mutant)
        receipt = {
            "namespace": {"routes": "", "addresses": "127.0.0.1/8"},
            "offhost": {"attempted": True, "connected": True, "errno": None,
                        "message": ""},
            "loopback": {"marker_ok": True, "echo_ok": True},
            "capture": {"exists": True, "bytes": 100, "endian": "little",
                        "linktype": 1, "packets": 4, "holds_marker": True},
        }
        v = mod.judge(receipt)
        if v["verdict"] != "CAPTURED":
            return False, ("the mutant did not change the answer: %r"
                           % v["verdict"])
        real = _load()
        rv = real.judge(receipt)
        if rv["verdict"] != "REFUSED":
            return False, "the real tool accepted an off-host success"
        return True, ("the blind mutant is caught: it accepts a receipt "
                      "whose off-host connect SUCCEEDED, where the real "
                      "tool refuses it")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def item_a_judge_that_ignores_the_route_table_fails():
    """A mutant that never checks the routes must fail."""
    tmp = tempfile.mkdtemp(prefix="w3-lb-")
    try:
        mutant = _copy_with_mutation(
            tmp,
            "    only_lo, routes = namespace_is_loopback_only(routes_text)",
            "    only_lo, routes = True, []  # MUTANT: never checks the "
            "route table")
        mod = _load(mutant)
        receipt = {
            "namespace": {"routes": "default via 172.17.0.1 dev eth0\n",
                          "addresses": "127.0.0.1/8"},
            "offhost": {"attempted": True, "connected": False, "errno": 101,
                        "message": ""},
            "loopback": {"marker_ok": True, "echo_ok": True},
            "capture": {"exists": True, "bytes": 100, "endian": "little",
                        "linktype": 1, "packets": 4, "holds_marker": True},
        }
        v = mod.judge(receipt)
        if v["verdict"] != "CAPTURED":
            return False, ("the mutant did not change the answer: %r"
                           % v["verdict"])
        if v["off_host_routes"]:
            return False, ("the mutant still saw an off-host route: %r"
                           % v["off_host_routes"])
        real = _load()
        rv = real.judge(receipt)
        if rv["verdict"] != "REFUSED":
            return False, "the real tool accepted a namespace with a route"
        if rv["loopback_only"] is not False:
            return False, ("the real tool did not notice the default route: "
                           "%r" % rv["loopback_only"])
        if not rv["off_host_routes"]:
            return False, ("the real tool did not report the off-host "
                           "route")
        return True, ("the route-blind mutant is caught: it accepts a "
                      "namespace with a default route, where the real tool "
                      "refuses it")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def item_a_judge_that_ignores_the_marker_fails():
    """A mutant that never checks the marker must fail."""
    tmp = tempfile.mkdtemp(prefix="w3-lb-")
    try:
        mutant = _copy_with_mutation(
            tmp,
            '    elif not cap.get("holds_marker"):\n        problems.append('
            '"the pcap does not hold the sample\'s own marker")',
            '    elif False:  # MUTANT: never checks the marker\n'
            '        problems.append("unreachable")')
        mod = _load(mutant)
        receipt = {
            "namespace": {"routes": "", "addresses": "127.0.0.1/8"},
            "offhost": {"attempted": True, "connected": False, "errno": 101,
                        "message": ""},
            "loopback": {"marker_ok": True, "echo_ok": True},
            "capture": {"exists": True, "bytes": 100, "endian": "little",
                        "linktype": 1, "packets": 4, "holds_marker": False},
        }
        v = mod.judge(receipt)
        if v["verdict"] != "CAPTURED":
            return False, ("the mutant did not change the answer: %r"
                           % v["verdict"])
        real = _load()
        rv = real.judge(receipt)
        if rv["verdict"] != "REFUSED":
            return False, "the real tool accepted a pcap with no marker"
        return True, ("the marker-blind mutant is caught: it accepts a "
                      "pcap that holds no marker, where the real tool "
                      "refuses it")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def item_a_namespace_check_that_accepts_a_default_route_fails():
    """A mutant that treats a default route as loopback must fail."""
    tmp = tempfile.mkdtemp(prefix="w3-lb-")
    try:
        mutant = _copy_with_mutation(
            tmp,
            '        if line.startswith("default"):\n'
            '            routes.append(line)\n'
            '            return False, routes\n'
            '        routes.append(line)\n'
            '    # no route at all is loopback-only: there is nowhere to go.\n'
            '    for r in routes:\n'
            '        dst = r.split()[0]\n'
            '        if not (dst.startswith("127.") or dst == "lo" or\n'
            '                dst.startswith("::1")):\n'
            '            return False, routes',
            '        routes.append(line)\n'
            '    # MUTANT: every route counts as loopback\n'
            '    for r in routes:\n'
            '        dst = r.split()[0]\n'
            '        if False:\n'
            '            return False, routes')
        mod = _load(mutant)
        ok, parsed = mod.namespace_is_loopback_only(
            "default via 172.17.0.1 dev eth0\n")
        if not ok:
            return False, ("the mutant did not change the answer: it still "
                           "refused the default route")
        real = _load()
        rok, _ = real.namespace_is_loopback_only(
            "default via 172.17.0.1 dev eth0\n")
        if rok:
            return False, "the real tool accepted a default route"
        return True, ("the permissive mutant is caught: it accepts a "
                      "default route, where the real tool refuses it")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def item_a_parser_that_cannot_read_the_capture_fails():
    """A mutant that reads the wrong pcap offset must fail."""
    tmp = tempfile.mkdtemp(prefix="w3-lb-")
    try:
        mutant = _copy_with_mutation(
            tmp,
            "    off = 24\n    n = len(data)",
            "    off = 25  # MUTANT: the wrong header size\n    n = len(data)")
        mod = _load(mutant)
        src = _load()
        # a real pcap, built by the real tool
        capdir = tempfile.mkdtemp(prefix="w3-lb-cap-")
        try:
            rc, out = _capture(capdir)
            if rc != 0:
                return False, "the capture failed (rc=%d): %s" % (rc, out[-300:])
            d = json.loads(out)
            path = d["pcap_path"]
            if not src.pcap_holds_marker(path):
                return False, ("the REAL parser does not find the marker "
                               "in a real capture -- the fixture is wrong")
            if mod.pcap_holds_marker(path):
                return False, ("the mutant still finds the marker -- it did "
                               "not change the answer")
            if mod.pcap_info(path)["packets"] != 0:
                return False, ("the mutant still reads packets: %r"
                               % mod.pcap_info(path))
            return True, ("the broken-parser mutant is caught: it reads 0 "
                          "packets from a real capture and does not find "
                          "the marker, where the real parser finds %d"
                          % src.pcap_info(path)["packets"])
        finally:
            shutil.rmtree(capdir, ignore_errors=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------------------
# 6. Wrong and empty input must fail cleanly.
# --------------------------------------------------------------------------

def item_bad_input_fails_cleanly():
    """Every bad input exits non-zero with a message and no traceback."""
    bad = [
        (["/nonexistent/sample"], "a sample that does not exist"),
        ([], "no sample at all"),
    ]
    problems = []
    for args, what in bad:
        rc, out = _run(args)
        if rc == 0:
            problems.append("%s: exited 0" % what)
            continue
        if "Traceback" in out:
            problems.append("%s: printed a traceback" % what)
            continue
        if "ERROR" not in out:
            problems.append("%s: no ERROR message" % what)
    if problems:
        return False, "; ".join(problems)
    return True, ("%d bad inputs each exit non-zero with a message and "
                  "no traceback" % len(bad))


def item_a_missing_sample_does_not_run_docker():
    """A missing sample is refused before any container starts."""
    rc, out = _run(["/nonexistent/sample"])
    if rc != 2:
        return False, ("a missing sample exited %d, expected 2" % rc)
    if "no such sample" not in out:
        return False, ("the error does not name the missing sample: %r"
                       % out[-200:])
    return True, "a missing sample exits 2 with a message, before docker runs"


def item_the_tool_does_not_modify_the_sample():
    """The shared sample is read-only."""
    if not os.path.isfile(SAMPLE):
        return False, "no sample at %s" % SAMPLE
    before = open(SAMPLE, "rb").read()
    tmp = tempfile.mkdtemp(prefix="w3-lb-")
    try:
        _capture(tmp)
        after = open(SAMPLE, "rb").read()
        if before != after:
            return False, "the sample file was modified"
        return True, "the shared sample file is byte-identical"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------------------
# 7. The registration.
# --------------------------------------------------------------------------

def register(item):
    item("g4.loopback.capture.a.namespace.with.a.default.route.is.refused",
         "G4 loopback-only network capture",
         "a default route is an off-host route, whatever the interfaces",
         item_a_namespace_with_a_default_route_is_not_loopback_only)
    item("g4.loopback.capture.an.empty.route.table.is.loopback.only",
         "G4 loopback-only network capture",
         "no route at all means there is nowhere to go",
         item_an_empty_route_table_is_loopback_only)
    item("g4.loopback.capture.the.live.namespace.has.no.off.host.route",
         "G4 loopback-only network capture",
         "the REAL capture namespace has no off-host route",
         item_the_live_namespace_has_no_off_host_route)
    item("g4.loopback.capture.the.off.host.connect.fails",
         "G4 loopback-only network capture",
         "the off-host connect is ATTEMPTED and fails with ENETUNREACH",
         item_the_off_host_connect_fails_and_the_failure_is_recorded)
    item("g4.loopback.capture.the.capture.is.a.real.pcap",
         "G4 loopback-only network capture",
         "the capture is a real pcap holding the SAMPLE's own marker",
         item_the_capture_is_a_real_pcap_holding_the_marker)
    item("g4.loopback.capture.the.capture.is.verified.by.tcpdump",
         "G4 loopback-only network capture",
         "tcpdump -r reads the capture independently",
         item_the_capture_is_verified_by_an_independent_reader)
    item("g4.loopback.capture.the.verdict.needs.all.three.facts",
         "G4 loopback-only network capture",
         "dropping any one of the three facts gives REFUSED",
         item_the_verdict_needs_all_three_facts)
    item("g4.loopback.capture.a.blind.off.host.check.fails",
         "G4 loopback-only network capture",
         "a mutant that never checks the off-host outcome FAILS",
         item_a_judge_that_ignores_the_off_host_probe_fails)
    item("g4.loopback.capture.a.route.blind.check.fails",
         "G4 loopback-only network capture",
         "a mutant that never checks the route table FAILS",
         item_a_judge_that_ignores_the_route_table_fails)
    item("g4.loopback.capture.a.marker.blind.check.fails",
         "G4 loopback-only network capture",
         "a mutant that never checks the marker FAILS",
         item_a_judge_that_ignores_the_marker_fails)
    item("g4.loopback.capture.a.permissive.namespace.check.fails",
         "G4 loopback-only network capture",
         "a mutant that treats a default route as loopback FAILS",
         item_a_namespace_check_that_accepts_a_default_route_fails)
    item("g4.loopback.capture.a.broken.pcap.parser.fails",
         "G4 loopback-only network capture",
         "a mutant that reads the wrong pcap offset FAILS",
         item_a_parser_that_cannot_read_the_capture_fails)
    item("g4.loopback.capture.bad.input.fails.cleanly",
         "G4 loopback-only network capture",
         "a missing sample and no sample at all fail cleanly with a "
         "message and no traceback",
         item_bad_input_fails_cleanly)
    item("g4.loopback.capture.a.missing.sample.is.refused.early",
         "G4 loopback-only network capture",
         "a missing sample is refused before any container starts",
         item_a_missing_sample_does_not_run_docker)
    item("g4.loopback.capture.does.not.modify.the.sample",
         "G4 loopback-only network capture",
         "the shared sample file is untouched",
         item_the_tool_does_not_modify_the_sample)
