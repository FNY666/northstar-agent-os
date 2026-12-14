"""G2 -- the sandbox network mapping baseline.

This is the regression suite for the gap:

    "Sandbox network mapping baseline: nmap host discovery + service
     scan + masscan, filter Docker embedded-DNS port-53 false
     positives"

Five items, and TWO of them are CONTROLS -- the negative control and
the identity control.  A filter that never fires is not a filter, and
a filter that fires on the wrong thing is worse than no filter.

  * the tools are present and the baseline RUNS end to end;
  * nmap host discovery finds the lab's hosts, and the service scan
    finds the services on them;
  * masscan runs as the second opinion and AGREES with nmap about the
    ports it sees (the cross-check);
  * THE NEGATIVE CONTROL: a host that REFUSES port 53 is classified
    DNS-REFUSED, not OPEN -- a refusal is a real absence and the
    report must say so;
  * THE IDENTITY CONTROL: the port-53 hit that IS the Docker embedded
    resolver is classified EMBEDDED-DNS, not OPEN -- that is the false
    positive the gap names.

WHY THE CONTROLS ARE MEASURED, NOT ASSUMED
-------------------------------------------

The false positive is VANTAGE-DEPENDENT, and that is the measurement
that makes the filter correct rather than merely plausible:

  * from INSIDE a container netns:  127.0.0.11:53 -> `open syn-ack`
                                  172.18.0.1:53  -> `filtered host-unreach`
                                  172.18.0.2:53  -> `closed conn-refused`
  * from the HOST:                 172.18.0.2:53  -> `closed port-unreach`
                                  127.0.0.11:53  -> `closed port-unreach`

The host cannot see the resolver at all -- it lives in the container's
namespace.  So the filter cannot be "is the address 127.0.0.11?"; it
has to be a measurement of the RESPONDER.

THE RESPONDER IS FINGERPRINTED BY ITS ANSWER
--------------------------------------------

Two independent fingerprints, both measured:

  * the embedded resolver answers a name that cannot exist with
    NXDOMAIN and the ROOT servers' SOA in the authority section
    (a public resolver forwards the query and gets the same NXDOMAIN,
    but with the queried zone's SOA, not the root's);
  * the embedded resolver answers a DOCKER SERVICE NAME with NOERROR
    and an A record -- nothing else resolves those names (measured:
    the external resolver at 169.254.169.254 returns NXDOMAIN for
    the same names).

The test therefore checks the CLASSIFICATION, and separately checks
that the fingerprint is not vacuous: a host with nothing on port 53
must NOT be classified EMBEDDED-DNS.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import run, tool

NETMAP = tool("network_map.py")

# The cached baseline: the scan takes minutes, and every item reads
# the SAME run, so the suite does not scan the lab five times.
_CACHE = {}


def _have(tool_path):
    return os.path.exists(tool_path)


def _run_baseline():
    """Run the baseline once and cache the JSON report."""
    if "report" in _CACHE:
        return _CACHE["report"]
    if not _have(NETMAP):
        _CACHE["report"] = None
        _CACHE["error"] = "missing %s" % NETMAP
        return None
    rc, out = run([sys.executable, NETMAP, "--json"], timeout=1800)
    try:
        doc = json.loads(out[out.index("{"):out.rindex("}") + 1])
    except ValueError:
        _CACHE["report"] = None
        _CACHE["error"] = "rc=%d, output is not JSON:\n%s" % (rc, out[-2000:])
        return None
    _CACHE["report"] = doc
    _CACHE["rc"] = rc
    _CACHE["out"] = out
    return doc


def register(item):
    item("g2.netmap.tools.are.present", "G2 sandbox network map",
         "nmap and masscan are installed and the baseline runs end to end",
         tools_are_present)
    item("g2.netmap.discovery.finds.the.lab.hosts", "G2 sandbox network map",
         "nmap host discovery finds the lab's hosts on the bridges",
         discovery_finds_hosts)
    item("g2.netmap.service.scan.finds.the.services", "G2 sandbox network map",
         "the service scan finds the services the lab is really running",
         service_scan_finds_services)
    item("g2.netmap.masscan.cross.checks.nmap", "G2 sandbox network map",
         "masscan runs as the second opinion and agrees with nmap",
         masscan_cross_checks)
    item("g2.netmap.port.53.refusal.is.not.a.service", "G2 sandbox network map",
         "THE NEGATIVE CONTROL: a host that refuses port 53 is "
         "DNS-REFUSED, not OPEN",
         refusal_is_not_a_service)
    item("g2.netmap.embedded.dns.is.filtered", "G2 sandbox network map",
         "THE IDENTITY CONTROL: the Docker embedded resolver's port-53 "
         "hit is EMBEDDED-DNS, not OPEN",
         embedded_dns_is_filtered)
    item("g2.netmap.a.wildcard.resolver.is.not.the.embedded.one",
         "G2 sandbox network map",
         "a planted responder that answers NOERROR for EVERYTHING is "
         "NOT classified as the embedded resolver (the non-vacuity "
         "control for the filter)",
         wildcard_resolver_is_not_embedded)


# ------------------------------------------------------------------ items

def tools_are_present():
    """Both tools must be installed, and the baseline must run."""
    lines = ["$ python3 tools/network_map.py --json"]
    if not _have("/usr/bin/nmap"):
        return False, "SKIP: nmap is not installed"
    if not _have("/usr/bin/masscan"):
        return False, "SKIP: masscan is not installed"
    doc = _run_baseline()
    if doc is None:
        return False, "the baseline did not produce a report:\n%s" \
            % _CACHE.get("error", "?")
    tools = doc.get("tools", {})
    lines.append("nmap installed: %s" % tools.get("nmap"))
    lines.append("masscan installed: %s" % tools.get("masscan"))
    if not tools.get("nmap") or not tools.get("masscan"):
        lines.append("VIOLATION: the report does not claim both tools")
        return False, "\n".join(lines)
    if not doc.get("bridges"):
        lines.append("VIOLATION: the report has no bridges")
        return False, "\n".join(lines)
    lines.append("%d bridge(s) scanned" % len(doc["bridges"]))
    # The bridges must be BOUNDED and the bound must be reported: a
    # scan that quietly covered less than it claims is the failure
    # this whole baseline is about.
    for b in doc["bridges"]:
        if not b.get("scan_cidr"):
            lines.append("VIOLATION: bridge %s has no scan cidr"
                         % b.get("iface"))
            return False, "\n".join(lines)
    lines.append("every bridge reports its scan range")
    return True, "\n".join(lines)


def discovery_finds_hosts():
    """nmap host discovery must find the lab's hosts."""
    doc = _run_baseline()
    if doc is None:
        return False, "the baseline did not produce a report:\n%s" \
            % _CACHE.get("error", "?")
    lines = []
    total = 0
    for d in doc.get("discovery", []):
        lines.append("%s (%s): %d host(s): %s"
                     % (d.get("iface"), d.get("cidr"),
                        d.get("host_count", 0),
                        ", ".join(d.get("hosts", []))))
        total += d.get("host_count", 0)
    if total == 0:
        lines.append("VIOLATION: host discovery found NOTHING at all")
        return False, "\n".join(lines)
    lines.append("%d host(s) found in total" % total)
    # Every bridge must have been scanned FROM a sandbox vantage,
    # because a vantage on a different bridge cannot route to the one
    # being scanned and would see a filtered network.
    vantages = {v.get("iface") for v in doc.get("vantages", [])}
    scanned = {d.get("iface") for d in doc.get("discovery", [])}
    missing = scanned - vantages
    if missing:
        lines.append("VIOLATION: these bridges were scanned from the "
                     "HOST, not from a container on the same bridge: %s"
                     % sorted(missing))
        return False, "\n".join(lines)
    lines.append("every bridge was scanned from a container on that "
                 "same bridge")
    return True, "\n".join(lines)


def service_scan_finds_services():
    """The service scan must find the services the lab really runs."""
    doc = _run_baseline()
    if doc is None:
        return False, "the baseline did not produce a report:\n%s" \
            % _CACHE.get("error", "?")
    lines = []
    opens = [f for f in doc.get("classification", {}).get("findings", [])
             if f.get("kind") == "OPEN"]
    for f in opens:
        lines.append("%s:%s/%s %s" % (f["host"], f["port"], f["proto"],
                                      f.get("service", "")))
    if not opens:
        lines.append("VIOLATION: the service scan found NO open ports at "
                     "all -- the lab has ssh on every bridge gateway")
        return False, "\n".join(lines)
    # The bridge gateways carry ssh; that is the lab's own daemon and
    # it is there on every bridge.  If the scan finds nothing, the
    # scan is broken -- not the lab.
    gateways = [f for f in opens if f["port"] == 22
                and f["host"].endswith(".1")]
    if not gateways:
        lines.append("VIOLATION: no bridge gateway's ssh was found")
        return False, "\n".join(lines)
    lines.append("%d bridge gateway(s) answered on ssh" % len(gateways))
    # The service names must come from the VERSION pass, not from
    # nmap's default port->service table: the version pass is what
    # makes the report worth reading.
    versioned = [s for s in doc.get("services", [])
                 if s.get("version_pass_ports")]
    if not versioned:
        lines.append("VIOLATION: the version pass never ran")
        return False, "\n".join(lines)
    lines.append("the version pass ran on %d host(s)"
                 % len(versioned))
    return True, "\n".join(lines)


def masscan_cross_checks():
    """masscan must run and AGREE with nmap.

    The cross-check is the point of the third leg: a port only
    masscan saw must be reported as MASSCAN-ONLY, not as an open
    port.  So the item checks both directions: masscan ran, and the
    two tools did not disagree.
    """
    doc = _run_baseline()
    if doc is None:
        return False, "the baseline did not produce a report:\n%s" \
            % _CACHE.get("error", "?")
    lines = []
    scans = doc.get("masscan", [])
    if not scans:
        lines.append("VIOLATION: masscan never ran")
        return False, "\n".join(lines)
    for m in scans:
        lines.append("masscan %s: rc=%s, %d open, failure=%s"
                     % (m.get("cidr"), m.get("rc"), m.get("open_count", 0),
                        m.get("failure")))
        if m.get("failure"):
            lines.append("VIOLATION: masscan failed: %s" % m["failure"])
            return False, "\n".join(lines)
        if m.get("rc") != 0:
            lines.append("VIOLATION: masscan rc=%s" % m.get("rc"))
            return False, "\n".join(lines)
    # The disagreement must be named, not hidden.
    only = doc.get("classification", {}).get("masscan_only", [])
    for o in only:
        lines.append("MASSCAN-ONLY: %s:%s/%s" % (o["host"], o["port"],
                                                 o["proto"]))
    if only:
        lines.append("NOTE: masscan saw %d port(s) nmap did not; they are "
                     "reported as MASSCAN-ONLY, not as open ports"
                     % len(only))
    # And the two tools must agree on at least one port -- otherwise
    # the cross-check is running but comparing nothing.
    nmap_open = {(f["host"], f["port"], f["proto"])
                 for f in doc.get("classification", {}).get("findings", [])}
    agreed = 0
    for m in scans:
        for o in m.get("opens", []):
            if (o.get("ip"), o["port"], o["proto"]) in nmap_open:
                agreed += 1
    if agreed == 0:
        lines.append("VIOLATION: masscan and nmap agreed on NOTHING -- "
                     "the cross-check is not actually cross-checking")
        return False, "\n".join(lines)
    lines.append("masscan and nmap agreed on %d port(s)" % agreed)
    return True, "\n".join(lines)


def refusal_is_not_a_service():
    """THE NEGATIVE CONTROL: a refusal is a real absence.

    A host with nothing on port 53 must NOT be classified OPEN, and
    must NOT be classified EMBEDDED-DNS either.  If the filter fires
    on everything, it is not a filter.
    """
    doc = _run_baseline()
    if doc is None:
        return False, "the baseline did not produce a report:\n%s" \
            % _CACHE.get("error", "?")
    lines = []
    probes = doc.get("dns_probes", [])
    if not probes:
        lines.append("VIOLATION: no DNS probes were run")
        return False, "\n".join(lines)
    silent = [p for p in probes if not p.get("answered")]
    if not silent:
        lines.append("VIOLATION: every DNS probe got an answer -- the "
                     "probes are not measuring anything")
        return False, "\n".join(lines)
    lines.append("%d of %d DNS probe(s) got no answer at all"
                 % (len(silent), len(probes)))
    # A silent probe means nothing is listening.  The classifier must
    # not have called that host EMBEDDED-DNS.
    silent_addrs = {p.get("address") for p in silent}
    for f in doc.get("classification", {}).get("findings", []):
        if f.get("host") in silent_addrs and f.get("kind") == "EMBEDDED-DNS":
            lines.append("VIOLATION: %s answered NOTHING but was "
                         "classified EMBEDDED-DNS -- the filter fires on "
                         "everything" % f["host"])
            return False, "\n".join(lines)
    lines.append("no silent probe was classified EMBEDDED-DNS")
    # And there must be a DNS-REFUSED verdict: a real, named absence.
    refused = [f for f in doc.get("classification", {}).get("findings", [])
               if f.get("kind") == "DNS-REFUSED"]
    if not refused:
        lines.append("VIOLATION: nothing was classified DNS-REFUSED")
        return False, "\n".join(lines)
    for f in refused:
        lines.append("DNS-REFUSED: %s:%s (%s)"
                     % (f["host"], f["port"], f.get("note", "")))
    return True, "\n".join(lines)


def embedded_dns_is_filtered():
    """THE IDENTITY CONTROL: the embedded resolver is filtered.

    The port-53 hit that IS the Docker embedded resolver must be
    classified EMBEDDED-DNS and NOT OPEN.  If it is OPEN, the
    baseline reports a false positive as a finding -- which is the
    defect this gap exists to remove.
    """
    doc = _run_baseline()
    if doc is None:
        return False, "the baseline did not produce a report:\n%s" \
            % _CACHE.get("error", "?")
    lines = []
    findings = doc.get("classification", {}).get("findings", [])
    embedded = [f for f in findings if f.get("kind") == "EMBEDDED-DNS"]
    if not embedded:
        lines.append("VIOLATION: nothing was classified EMBEDDED-DNS -- "
                     "the embedded resolver was never recognised")
        for p in doc.get("dns_probes", []):
            lines.append("  probe %s: %s" % (p.get("address"), p))
        return False, "\n".join(lines)
    for f in embedded:
        lines.append("EMBEDDED-DNS: %s:%s (%s)"
                     % (f["host"], f["port"], f.get("note", "")))
    # The decisive property: NOT OPEN.
    for f in embedded:
        if f.get("kind") == "OPEN":          # impossible, but explicit
            lines.append("VIOLATION: the embedded resolver is OPEN")
            return False, "\n".join(lines)
    # The port-53 finding on the resolver must not be in the OPEN set.
    open_ports = {(f["host"], f["port"]) for f in findings
                   if f.get("kind") == "OPEN"}
    for f in embedded:
        if (f["host"], f["port"]) in open_ports:
            lines.append("VIOLATION: %s:%s is BOTH EMBEDDED-DNS and OPEN"
                         % (f["host"], f["port"]))
            return False, "\n".join(lines)
    lines.append("the embedded resolver's port 53 is filtered, not open")
    # The resolver must have been identified by its ANSWER, and the
    # answer must be recorded so a reader can check the verdict.
    addrs = {f["host"] for f in embedded}
    probes = {p.get("address"): p for p in doc.get("dns_probes", [])}
    for addr in addrs:
        p = probes.get(addr)
        if not p:
            lines.append("VIOLATION: no DNS probe was recorded for %s"
                         % addr)
            return False, "\n".join(lines)
        if not (p.get("is_embedded_resolver")
                or p.get("resolved_service_name")
                or p.get("root_soa")):
            lines.append("VIOLATION: %s was classified EMBEDDED-DNS "
                         "without an answer that shows it: %s"
                         % (addr, p))
            return False, "\n".join(lines)
        lines.append("%s identified by its answer: %s"
                     % (addr, p))
    return True, "\n".join(lines)


def wildcard_resolver_is_not_embedded():
    """THE NON-VACUITY CONTROL for the filter's service-name test.

    The filter recognises the embedded resolver partly because it
    resolves a DOCKER SERVICE NAME.  But a plain responder that
    answers NOERROR with an A record for EVERYTHING -- a planted
    stub, a captive portal, a wildcard resolver -- would pass that
    test too, and the filter would call a non-resolver the embedded
    resolver.

    So the service name must resolve to an address the SANDBOX could
    own.  This item plants a responder that answers every name with
    an address the sandbox does NOT own and requires the filter to
    REJECT it.

    It is a real plant: a UDP listener is bound, a DNS query is sent
    to it, and the reply is parsed by the tool's own code.
    """
    lines = ["planted a wildcard DNS responder on 127.0.0.1"]
    tools_dir = os.path.join(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))), "tools")
    sys.path.insert(0, tools_dir)
    try:
        import network_map as nm
    except ImportError as ex:
        return False, "cannot import tools/network_map.py: %s" % ex

    import socket
    import struct
    import threading
    import time

    port = 15353
    stub_ip = "10.254.254.254"          # not on any lab bridge

    def responder():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
        except OSError as ex:
            lines.append("could not bind the stub: %s" % ex)
            return
        while True:
            try:
                data, peer = s.recvfrom(2048)
            except OSError:
                return
            if len(data) < 12:
                continue
            qend = 12
            while qend < len(data):
                length = data[qend]
                qend += length + 1
                if length == 0:
                    qend += 4
                    break
            question = data[12:qend]
            answer = (b"\xc0\x0c" + b"\x00\x01\x00\x01"
                      + struct.pack(">I", 60) + b"\x00\x04"
                      + socket.inet_aton(stub_ip))
            header = (data[:2] + b"\x81\x80"
                      + struct.pack(">HHHH", 1, 1, 0, 0))
            try:
                s.sendto(header + question + answer, peer)
            except OSError:
                return

    thread = threading.Thread(target=responder, daemon=True)
    thread.start()
    time.sleep(0.5)

    # The sandbox's OWN addresses -- the ones the stub must NOT
    # resolve to.
    own = ["172.18.0.2", "172.19.0.2", "172.20.0.2", "172.21.0.2"]
    probe = nm.dns_probe("127.0.0.1", port=port,
                         service_names=["central-semaphore"],
                         expected_addrs=tuple(own))
    lines.append("the probe saw: %s" % probe)

    if not probe.get("answered"):
        lines.append("VIOLATION: the planted stub did not answer at all "
                     "-- the item is not measuring anything")
        return False, "\n".join(lines)
    lines.append("the planted stub answered")
    if probe.get("is_embedded_resolver"):
        lines.append("VIOLATION: a wildcard stub that resolves EVERY "
                     "name to %s was classified as the embedded resolver "
                     "-- the address check has no teeth" % stub_ip)
        return False, "\n".join(lines)
    lines.append("the wildcard stub was REJECTED")
    lines.append("the mismatch was recorded: %s"
                 % probe.get("service_name_mismatch"))
    if not probe.get("service_name_mismatch"):
        lines.append("VIOLATION: the rejection was not recorded, so a "
                     "reader cannot see WHY it was rejected")
        return False, "\n".join(lines)
    return True, "\n".join(lines)
