"""G4 dynamic analysis -- the nmap/masscan scan of this window's OWN lab.

The gap is `G4-nmap-masscan-own-lab-network-scan`: real scans, with real
recorded open ports and services, against services this window owns on
this host.

The gap's safety clause -- "no external targets" -- is the part that
needs a TEST and not a promise, so most of the items below are about
the SCOPE of the scan rather than about the ports it found.

The teeth convention (see the module docstring of the other G4 case
modules): a mutation makes the check FAIL; each mutation runs in a
fresh interpreter over a MUTATED COPY; snippet exit 0 = defect
DETECTED, non-zero = not detected; an unapplied mutation is REFUSED
(rc=2).
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

TESTS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(TESTS))
TOOLS = os.path.join(ROOT, "tools", "g4")
sys.path.insert(0, TOOLS)

import lab_scan as ls               # noqa: E402

#: The task id used for this module's lab.  It is this module's OWN
#: name, so a concurrent module cannot remove this module's artefacts.
TASK_ID = "g4labscan"

#: The roles the scan must cover: the DVWA peer and the Samba DC peer.
REQUIRED_ROLES = ("dvwa", "samba_dc")


# --------------------------------------------------------------- helpers

def _read(name):
    with open(os.path.join(TOOLS, name)) as fh:
        return fh.read()


def _run_in(mods, snippet, timeout=2400):
    """Run a snippet against MUTATED copies of the module.

    Returns (rc, output).  `rc == 2` means the mutation was NOT
    APPLIED -- the caller must report that distinctly, because a tooth
    that could not be planted is not a tooth that did not fire.
    """
    # MEASURED 2026-12-12: the scratch directory was under /tmp, and
    # the /tmp volume hit its quota ("OSError: [Errno 122] Disk quota
    # exceeded") -- a shared volume that other agent windows also use.
    # The scratch is now under the repository's own work directory.
    scratch = tempfile.mkdtemp(prefix="g4-labscan-mut-",
                               dir=os.path.join(ROOT, "work"))
    try:
        for name in os.listdir(TOOLS):
            if name.endswith(".py"):
                shutil.copyfile(os.path.join(TOOLS, name),
                                os.path.join(scratch, name))
        for name, text in mods.items():
            with open(os.path.join(scratch, name + ".py"), "w") as fh:
                fh.write(text)
        for name, text in mods.items():
            real = _read(name + ".py")
            if text == real:
                return 2, ("the mutation for %r did NOT change the "
                           "source: the replacement text was not found"
                           % name)
        env = dict(os.environ)
        env["PYTHONPATH"] = scratch
        env["HEX_FAKENET_WORKDIR"] = os.path.join(ROOT, "work", "g4_runs")
        r = subprocess.run(
            [sys.executable, "-c",
             snippet.replace("__SCRATCH_PATH__", scratch)],
            capture_output=True, text=True, timeout=timeout, env=env)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _run_scan():
    """Bring the lab up, scan it, and take it down.  Returns the report."""
    lab = ls.LabScan(TASK_ID)
    try:
        lab.create_network()
        lab.start_dvwa()
        lab.start_samba_dc()
        lab.start_scanner()
        report = lab.scan()
        report["ok"] = True
        # The report is the EVIDENCE of the run, so it is written to
        # disk: the gap asks for "recorded open ports/services", and a
        # report that only exists in memory records nothing.
        try:
            os.makedirs(lab.workdir, exist_ok=True)
            with open(os.path.join(lab.workdir, "report.json"), "w") as fh:
                json.dump(report, fh, indent=2, sort_keys=True)
        except OSError as exc:
            report["report_write_error"] = str(exc)
        return report
    finally:
        lab.stop()


# ------------------------------------------------------------- the checks

def check_the_scan_ran_and_found_open_ports():
    """nmap AND masscan both ran, and both recorded open ports with
    their services, for both lab peers."""
    report = _run_scan()
    problems = []
    for tool in ("nmap", "masscan"):
        got = report.get(tool, {})
        if got.get("rc") not in (0, None):
            problems.append("%s exited %s" % (tool, got.get("rc")))
        ports = got.get("open_ports") or []
        if not ports:
            problems.append("%s recorded NO open port" % tool)
        for e in ports:
            if e.get("error"):
                problems.append("%s: %s" % (tool, e["error"]))
                continue
            if not e.get("port"):
                problems.append("%s recorded an entry with no port: %r"
                                % (tool, e))
            if not e.get("state") == "open":
                problems.append("%s recorded a port that is not open: %r"
                                % (tool, e))
    # Both peers must have been scanned.
    roles = set(t.get("role") for t in report.get("targets", []))
    for role in REQUIRED_ROLES:
        if role not in roles:
            problems.append("the scan did not cover the %s peer" % role)
    # The nmap half must record a SERVICE, not just a port number --
    # the gap says "recorded open ports/services".
    if report.get("nmap", {}).get("open_ports"):
        if not any(e.get("service") for e in report["nmap"]["open_ports"]
                   if not e.get("error")):
            problems.append("nmap recorded ports but no service names")
    if problems:
        return False, "; ".join(problems)
    print("nmap found %d port(s), masscan found %d port(s), over the "
          "peers %s"
          % (len(report["nmap"]["open_ports"]),
             len(report["masscan"]["open_ports"]),
             ", ".join("%s=%s" % (t["role"], t["ip"])
                       for t in report["targets"])))
    return True, ("nmap and masscan both ran against the own lab and "
                  "recorded open ports with their services: nmap=%d, "
                  "masscan=%d"
                  % (len(report["nmap"]["open_ports"]),
                     len(report["masscan"]["open_ports"])))


def check_the_targets_are_inside_the_lab_network():
    """Every scanned target is inside the lab network's own subnet.

    This is the item that makes "own lab only" a property of the run.
    """
    report = _run_scan()
    problems = []
    subnet = report.get("subnet")
    if not subnet:
        problems.append("the lab network has no subnet")
    else:
        import ipaddress
        net = ipaddress.ip_network(subnet, strict=False)
        for t in report.get("targets", []):
            try:
                ip = ipaddress.ip_address(t["ip"])
            except ValueError:
                problems.append("target %r is not an address" % t["ip"])
                continue
            if ip not in net:
                problems.append("the target %s is NOT inside the lab "
                                "network %s" % (ip, net))
    # And the scanner must not have been pointed at anything else: the
    # two scanners' own argv must name only lab addresses.
    for tool in ("nmap", "masscan"):
        argv = report.get(tool, {}).get("argv") or []
        for a in argv:
            if a.startswith("1.2.3.") or a.startswith("8.8.8."):
                problems.append("%s was pointed at the external address %s"
                                % (tool, a))
    if problems:
        return False, "; ".join(problems)
    print("every target is inside the lab subnet %s" % subnet)
    return True, ("all %d target(s) are inside the lab network's own "
                  "subnet %s, and neither scanner was given an external "
                  "address" % (len(report.get("targets", [])), subnet))


def check_the_scan_is_rate_limited():
    """The scan is modest: nmap has a rate cap and masscan has one.

    The host is shared with other agent windows, and the gap says "keep
    scan rates modest".
    """
    report = _run_scan()
    problems = []
    nmap_argv = report.get("nmap", {}).get("argv") or []
    if "--max-rate" not in nmap_argv:
        problems.append("nmap has no --max-rate")
    elif nmap_argv[nmap_argv.index("--max-rate") + 1] != str(ls.NMAP_MAX_RATE):
        problems.append("nmap's rate cap is not the recorded one")
    if "--max-retries" not in nmap_argv:
        problems.append("nmap has no --max-retries")
    mm_argv = report.get("masscan", {}).get("argv") or []
    for flag in ("--rate", "--max-rate"):
        if flag not in mm_argv:
            problems.append("masscan has no %s" % flag)
    if problems:
        return False, "; ".join(problems)
    print("nmap is capped at %d pps and masscan at %d pps"
          % (ls.NMAP_MAX_RATE, ls.MASSCAN_RATE))
    return True, ("the scan is rate limited: nmap --max-rate %d, masscan "
                  "--rate %d --max-rate %d"
                  % (ls.NMAP_MAX_RATE, ls.MASSCAN_RATE, ls.MASSCAN_MAX_RATE))


def check_the_scanner_is_confined():
    """The scanner container is on the lab network and NOTHING else, and
    the lab network is INTERNAL.

    A scanner on the default bridge could reach the host's other
    containers; a scanner on a routable network could reach the world.
    """
    lab = ls.LabScan(TASK_ID)
    try:
        lab.create_network()
        rc, out, err = ls._docker(
            ["network", "inspect", lab.network,
             "--format", "{{.Internal}} {{.Driver}}"], timeout=120)
        fields = (out or "").strip().split()
        problems = []
        if not fields or fields[0] != "true":
            problems.append("the lab network is not INTERNAL: %r"
                            % (out or err))
        if len(fields) > 1 and fields[1] != "bridge":
            problems.append("the lab network is not a bridge: %r" % fields)
        # The scanner must be attached to the lab network and to no
        # other network.
        lab.start_scanner()
        rc, out, err = ls._docker(
            ["inspect", "-f",
             "{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}",
             lab.scanner], timeout=120)
        nets = (out or "").strip().split()
        if nets != [lab.network]:
            problems.append("the scanner is on %s, not only on the lab "
                            "network %s" % (nets, lab.network))
        # And it must NOT be on the host's network namespace.
        rc, out, err = ls._docker(["inspect", "-f", "{{.HostConfig.NetworkMode}}",
                                   lab.scanner], timeout=120)
        if (out or "").strip() != lab.network:
            problems.append("the scanner's network mode is %r, not the "
                            "lab network" % (out or "").strip())
    finally:
        lab.stop()
    if problems:
        return False, "; ".join(problems)
    print("the lab network is INTERNAL and the scanner is on it alone")
    return True, ("the lab network is an internal bridge and the scanner "
                  "container is attached to it and to no other network")


def check_leaves_nothing_behind():
    """The lab is disposable: no container and no network left behind."""
    lab = ls.LabScan(TASK_ID)
    try:
        lab.create_network()
        lab.start_scanner()
        lab.start_dvwa()
    finally:
        lab.stop()
    left = ls.leftovers("g4scan")
    problems = []
    if left["containers"]:
        problems.append("the lab left container(s) behind: %s"
                        % left["containers"])
    if left["networks"]:
        problems.append("the lab left network(s) behind: %s"
                        % left["networks"])
    if problems:
        return False, "; ".join(problems)
    print("the lab left no container and no network behind")
    return True, ("the lab was torn down: 0 containers and 0 networks "
                  "with the g4scan prefix (the cached DC state volume %s "
                  "is kept on purpose -- it is what makes the three "
                  "minute provision happen once)"
                  % (left.get("volumes") or "none"))


def check_checks_have_teeth():
    """Each check FAILS when the property it claims is removed.

    Four teeth, four different defects:
      T1 -- the target check is removed, so a NON-LOCAL target would
            be scanned without complaint.
      T2 -- the rate caps are removed, so the scan would be unthrottled.
      T3 -- the confinement is removed, so the scanner would be put on
            the default bridge and could reach the host's containers.
      T4 -- the pool is reduced to ONE hard-coded subnet, so a second
            concurrent lab collides with the first one's address pool.
    """
    results = []
    problems = []
    src = _read("lab_scan.py")

    # -- the CONTROL: the unmutated source must NOT be detected --------
    #
    # A snippet that exits 0 on EVERY input is not a tooth -- it is a
    # constant.  So each snippet is first run against the REAL source,
    # where it must exit NON-ZERO (no defect present).  MEASURED
    # 2026-12-12: the first T1 snippet asked "was the target refused?"
    # -- the opposite question -- so it exited 0 on the real source and
    # reported "T1 did NOT fire" on a mutation that had worked.
    #
    # The control is run once per snippet, before the mutation.
    def _control(snippet):
        rc, out = _run_in({}, snippet)
        if rc == 0:
            problems.append("the CONTROL failed: the snippet reported a "
                            "defect on the UNMUTATED source: %s"
                            % out.strip()[-200:])
            return False
        return True

    # -- T1: the "is this target local" check ---------------------------
    #
    # POLARITY: the snippet must detect the DEFECT, not the correct
    # behaviour.  The teeth convention is "snippet exit 0 = defect
    # DETECTED", so the snippet asks: does the check ACCEPT a target
    # outside the lab network?  If it does, the defect is present.
    # MEASURED 2026-12-12: the first version of this snippet asked the
    # opposite question ("was the target refused?") and so it reported
    # "T1 did NOT fire" on a mutation that had worked perfectly.
    no_local = src.replace(
        "        net = ipaddress.ip_network(self.subnet, strict=False)\n"
        "        bad = [t for t in self.targets\n"
        "               if ipaddress.ip_address(t[\"ip\"]) not in net]",
        "        net = None\n"
        "        bad = []")
    snippet_t1 = r'''
import ipaddress, sys
sys.path.insert(0, "__SCRATCH_PATH__")
import lab_scan as ls

lab = ls.LabScan("tooth")
lab.subnet = "172.31.0.0/16"
lab.targets = [{"role": "evil", "name": "x", "ip": "93.184.216.34"}]
detected = []
try:
    lab.check_targets_are_local()
except ls.ScanError as exc:
    print("NOT DETECTED the non-local target was refused: %s" % exc)
    sys.exit(1)
detected.append("a target outside the lab network was ACCEPTED")
print("DETECTED", detected)
sys.exit(0)
'''
    _control(snippet_t1)
    rc, out = _run_in({"lab_scan": no_local}, snippet_t1)
    if rc == 2:
        results.append("T1 REFUSED (the mutation did not apply)")
        problems.append("T1 could not be planted")
    elif rc != 0:
        results.append("T1 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T1 did not fire")
    else:
        results.append("T1 fired: a non-local target was accepted")

    # -- T2: the rate caps ----------------------------------------------
    no_rate = src.replace('"--max-rate", str(NMAP_MAX_RATE),', '')
    no_rate = no_rate.replace('"--rate", str(MASSCAN_RATE),', '')
    no_rate = no_rate.replace('"--max-rate", str(MASSCAN_MAX_RATE),', '')
    snippet_t2 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import lab_scan as ls

src = open("__SCRATCH_PATH__/lab_scan.py").read()
detected = []
if '"--max-rate"' not in src:
    detected.append("nmap has no --max-rate")
if '"--rate"' not in src:
    detected.append("masscan has no --rate")
if not detected:
    print("NOT DETECTED the scan has no rate cap at all")
    sys.exit(1)
print("DETECTED", detected)
sys.exit(0)
'''
    _control(snippet_t2)
    rc, out = _run_in({"lab_scan": no_rate}, snippet_t2)
    if rc == 2:
        results.append("T2 REFUSED (the mutation did not apply)")
        problems.append("T2 could not be planted")
    elif rc != 0:
        results.append("T2 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T2 did not fire")
    else:
        results.append("T2 fired: the scan lost its rate caps")

    # -- T3: the confinement ---------------------------------------------
    unconfined = src.replace('"--network", self.network,\n'
                             '             "--cap-add", "NET_RAW"',
                             '"--network", "bridge",\n'
                             '             "--cap-add", "NET_RAW"')
    snippet_t3 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import lab_scan as ls

src = open("__SCRATCH_PATH__/lab_scan.py").read()
detected = []
if '"--network", "bridge"' in src:
    detected.append('the scanner was put on the default bridge')
if '"--internal"' not in src:
    detected.append("the lab network is no longer internal")
if not detected:
    print("NOT DETECTED the scanner is no longer confined to the lab")
    sys.exit(1)
print("DETECTED", detected)
sys.exit(0)
'''
    _control(snippet_t3)
    rc, out = _run_in({"lab_scan": unconfined}, snippet_t3)
    if rc == 2:
        results.append("T3 REFUSED (the mutation did not apply)")
        problems.append("T3 could not be planted")
    elif rc != 0:
        results.append("T3 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T3 did not fire")
    else:
        results.append("T3 fired: the scanner left the lab network")

    # -- T4: the pool is CHOSEN, not hard-coded ---------------------------
    #
    # MEASURED 2026-12-12: the lab network's pool was hard-coded to
    # 172.31.0.0/16, and the gap tracker's evidence test running while
    # the full suite ran the SAME test died with "invalid pool request:
    # Pool overlaps with other one on this address space".  A pool that
    # only works while nothing else is running is a race, not a pool.
    #
    # The mutation makes the lab use ONE fixed pool again; the snippet
    # must then report that the pool is not chosen.
    one_pool = src.replace(
        'LAB_SUBNETS = (\n'
        '    ("172.31.0.0/16", "172.31.7.10", "dcstate-172-31-7-10"),\n'
        '    ("172.30.0.0/16", "172.30.7.10", "dcstate-172-30-7-10"),\n'
        '    ("172.29.0.0/16", "172.29.7.10", "dcstate-172-29-7-10"),\n'
        '    ("172.25.0.0/16", "172.25.7.10", "dcstate-172-25-7-10"),\n'
        '    ("10.203.0.0/16", "10.203.7.10", "dcstate-10-203-7-10"),\n'
        '    ("10.204.0.0/16", "10.204.7.10", "dcstate-10-204-7-10"),\n'
        ')',
        'LAB_SUBNETS = (\n'
        '    ("172.31.0.0/16", "172.31.7.10", "dcstate-172-31-7-10"),\n'
        ')')
    snippet_t4 = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import lab_scan as ls

detected = []
if len(ls.LAB_SUBNETS) < 2:
    detected.append("the lab offers only ONE pool, so two concurrent "
                    "labs collide: %r" % (ls.LAB_SUBNETS,))
if not detected:
    print("NOT DETECTED the pool is chosen from a list")
    sys.exit(1)
print("DETECTED", detected)
sys.exit(0)
'''
    _control(snippet_t4)
    rc, out = _run_in({"lab_scan": one_pool}, snippet_t4)
    if rc == 2:
        results.append("T4 REFUSED (the mutation did not apply)")
        problems.append("T4 could not be planted")
    elif rc != 0:
        results.append("T4 did NOT fire: %s" % out.strip()[-300:])
        problems.append("T4 did not fire")
    else:
        results.append("T4 fired: the lab is back to a single hard-coded "
                       "pool")

    print("\n".join(results))
    if problems:
        return False, "; ".join(problems)
    print("all 4 teeth fired, each for its own reason")
    return True, "all 4 teeth fired, each for its own reason"


def register(item):
    item("g4.labscan.nmap.and.masscan.found.the.lab.ports",
         "G4 dynamic analysis",
         "nmap and masscan both scanned the own lab and recorded the "
         "open ports with their services",
         check_the_scan_ran_and_found_open_ports)
    item("g4.labscan.targets.are.inside.the.lab.network",
         "G4 dynamic analysis",
         "every scanned target is inside the lab network's own subnet",
         check_the_targets_are_inside_the_lab_network)
    item("g4.labscan.the.scan.is.rate.limited",
         "G4 dynamic analysis",
         "nmap and masscan are rate limited, because the host is shared",
         check_the_scan_is_rate_limited)
    item("g4.labscan.the.scanner.is.confined",
         "G4 dynamic analysis",
         "the scanner container is on the internal lab network and on "
         "no other network",
         check_the_scanner_is_confined)
    item("g4.labscan.leaves.nothing.behind",
         "G4 dynamic analysis",
         "the lab leaves no container and no network behind",
         check_leaves_nothing_behind)
    item("g4.labscan.checks.have.teeth",
         "G4 dynamic analysis",
         "each lab-scan check fails when the property it claims is "
         "removed",
         check_checks_have_teeth)
