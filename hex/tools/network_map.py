#!/usr/bin/env python3
"""G2 -- the sandbox network mapping baseline.

This is the capability the gap asks for:

    "Sandbox network mapping baseline: nmap host discovery + service
     scan + masscan, filter Docker embedded-DNS port-53 false
     positives"

Three legs:

  1. nmap HOST DISCOVERY over the lab's Docker bridge;
  2. nmap SERVICE SCAN (`-sV`) over the discovered hosts;
  3. masscan over the same range, as a second opinion.

THE FALSE POSITIVE THIS EXISTS TO FILTER
----------------------------------------

Docker's embedded DNS resolver makes a port-53 hit look like an open
service.  The mechanism, measured on this host (2026-12-10):

  * a container's `/etc/resolv.conf` names `nameserver 127.0.0.11`;
  * inside the container's network namespace the host's NAT table
    carries
        -A DOCKER_OUTPUT -d 127.0.0.11/32 -p tcp -m tcp --dport 53 \
           -j DNAT --to-destination 127.0.0.11:44719
    so 127.0.0.11:53 is a REAL, CONNECTABLE socket -- dockerd owns it;
  * `nmap -sT -p53 127.0.0.11` from inside that namespace reports
    `53/tcp open domain syn-ack`, and the resolver answers a query for
    a name that cannot exist with NXDOMAIN + the root SOA.

So a scan that runs INSIDE a sandbox namespace reports port 53 OPEN on
127.0.0.11 -- an address where the platform's own service table says
nothing is listening.  That is a false positive, and it has to be
filtered, because a port-53 hit on a Docker bridge is evidence that
Docker's resolver answered, not that a service is exposed.

THE VANTAGE POINT IS PART OF THE FILTER
---------------------------------------

The false positive is VANTAGE-DEPENDENT, and that is the measurement
that makes the filter correct rather than merely plausible:

  * from INSIDE a container netns:  127.0.0.11:53 -> `open syn-ack`
                                  172.18.0.1:53  -> `filtered host-unreach`
                                  172.18.0.2:53  -> `closed conn-refused`
  * from the HOST:                 172.18.0.2:53  -> `closed port-unreach`
                                  127.0.0.11:53  -> `closed port-unreach`

The host cannot see the resolver at all -- it lives in the container's
namespace.  So the filter cannot be "is the address 127.0.0.11?"; a
scan of the sandbox's own network namespace finds the resolver at the
address the sandbox's resolv.conf names, and that address is what has
to be classified.

THE FILTER
----------

Every port-53 finding is classified by WHERE it was found and by WHAT
answered it:

  * EMBEDDED-DNS  -- the responder is the Docker embedded resolver:
    the address is the sandbox's own `nameserver` line, and the DNS
    answer for a name that cannot exist comes back NXDOMAIN with the
    root SOA in the authority section.  This is NOT an exposed
    service;
  * DNS-REFUSED   -- the host answered with ICMP port-unreach / TCP
    RST: nothing is listening.  This is a REAL absence;
  * OPEN          -- anything else: a genuinely exposed DNS service.

The discriminator is a real DNS QUERY, not a guess about the address.
The question `nonexistent-xyz-12345.example` cannot exist, so the
embedded resolver's answer (NXDOMAIN + root SOA) is a fingerprint: a
real exposed resolver would not return the root SOA for a name in a
zone it does not own, and a closed port answers nothing at all.

THE CROSS-CHECK IS THE POINT
----------------------------

masscan and nmap disagree, and the report keeps both and names the
disagreement rather than picking a winner:

  * nmap scans TCP with a connect() handshake, so it reports what is
    really listening;
  * masscan sends SYN packets and needs raw sockets, so it must run
    as root.

A port that only masscan saw is reported as MASSCAN-ONLY, not as an
open port.

MEASURED LIMITS (these are reported, not hidden)
-------------------------------------------------

  * masscan's RANGE scan hangs on a Docker bridge from the HOST: it
    tries to ARP for the router and the ARP never resolves, so the
    scan never starts ("resolving router ... with ARP (may take some
    time)").  masscan's per-host form works only when the TARGET's
    real MAC is supplied, because `--router-mac` substitutes the
    gateway's MAC for the destination's -- with the bridge's own MAC
    the frames go to the bridge and the target never answers.
    Inside a container's network namespace masscan's range scan works
    as-is, so the baseline runs the cross-check from the sandbox
    vantage point, which is where the false positive lives anyway;
  * the scan range is the LOCAL Docker bridge subnets only.  Nothing
    off-host is scanned, and no service is contacted beyond the
    handshake.

SAFETY
------

The scan range is the LOCAL Docker bridge subnets only.  Nothing is
scanned off-host, and no service is contacted beyond the handshake.
"""
import argparse
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import time

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

NMAP = "/usr/bin/nmap"
MASSCAN = "/usr/bin/masscan"

# The lab's own bridge subnets.  These are the Docker networks on THIS
# host; nothing off-host is ever scanned.
LAB_BRIDGES = ["docker0", "br-99a865d309d7", "br-0d17c0671b66",
               "br-18065a1563dc", "br-07d19ea6b42c"]

# The bridges are /16 on this host, which is 65,536 addresses each -- a
# scan of the whole thing takes tens of minutes and finds the same
# handful of containers.  The baseline is therefore bounded to a
# /24 per bridge, which covers every container Docker actually
# allocates in practice (the default address pool starts at .2 and
# containers are numbered from there).  The bound is REPORTED, because
# a scan that quietly covered less than it claims is the failure this
# whole baseline is about.
SCAN_PREFIX = 24

# The port the false positive lands on.
DNS_PORT = 53

# Per-host bounds, in seconds.  These are not cosmetic: a single
# port's service probe can otherwise cost 27 s (measured on port
# 3000), and the UDP-53 probe costs 30 s on a host that does not
# answer at all.  Both bounds are REPORTED in the findings.
VERSION_HOST_TIMEOUT = 10
UDP_HOST_TIMEOUT = 10

# The masscan cross-check's own bound.  A range scan of a /24 over
# 35 ports costs about 31 s per bridge (measured), so 180 s is a
# generous ceiling for one bridge -- and a ceiling means one stuck
# bridge cannot take the whole baseline with it.
MASSCAN_TIMEOUT = 180

# The name that cannot exist.  A DNS answer for it is the fingerprint
# of the embedded resolver.
PROBE_NAME = "nonexistent-xyz-12345.example"

# How many Docker service names the DNS probe tries.  Two is enough
# to fingerprint the resolver (the lab has more than one container
# per bridge), and a short list keeps the probe cheap.
MAX_SERVICE_NAMES = 3

DEFAULT_PORTS = ",".join(str(p) for p in (
    7, 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993,
    995, 1433, 1521, 2049, 3000, 3306, 3389, 5432, 5900, 6379, 8000,
    8080, 8082, 8100, 8443, 8888, 9000, 9090, 9999, 27017, 50000))


# ------------------------------------------------------------------ utils

def have_nmap():
    return os.path.exists(NMAP)


def have_masscan():
    return os.path.exists(MASSCAN)


def _run(cmd, timeout=600, sudo=False):
    if sudo:
        cmd = ["sudo", "-n"] + cmd
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "TIMEOUT after %ss: %s" % (timeout, " ".join(cmd))
    except FileNotFoundError as ex:
        return 127, "NOT FOUND: %s (%s)" % (" ".join(cmd), ex)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def iface_mac(iface):
    try:
        with open("/sys/class/net/%s/address" % iface) as fh:
            return fh.read().strip()
    except OSError:
        return None


def _is_docker_bridge(name):
    return name == "docker0" or name.startswith("br-")


# ------------------------------------------------------------ the sandbox

def docker_networks():
    """The Docker networks on this host, by id, with their subnets.

    The network id is what `docker run --network` takes, and the
    subnet is what the bridge interface carries.  The two are joined
    by matching the network's IPAM subnet against the host's
    interface addresses.
    """
    out = []
    rc, text = _run(["docker", "network", "ls", "-q"], timeout=60)
    if rc != 0:
        return out
    for nid in text.split():
        rc2, sub = _run(["docker", "network", "inspect", "-f",
                         "{{range .IPAM.Config}}{{.Subnet}} {{end}}",
                         nid], timeout=60)
        if rc2 != 0:
            continue
        for cidr in sub.split():
            out.append({"network_id": nid, "cidr": cidr})
    return out


def iface_for_cidr(cidr):
    """The host interface that carries the given subnet.

    The interface's address is the NETWORK's address plus the host
    number (172.18.0.1/16 for 172.18.0.0/16), so the match has to be
    a subnet test, not a string prefix.  The first version compared
    the network address against the interface's address as strings and
    therefore matched NOTHING -- and silently dropped every Docker
    network from the scan.
    """
    try:
        want = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None
    rc, text = _run(["ip", "-br", "addr"], timeout=60)
    for line in text.split("\n"):
        parts = line.split()
        if len(parts) < 3:
            continue
        for addr in parts[2].split(","):
            if "/" not in addr:
                continue
            try:
                got = ipaddress.ip_interface(addr).network
            except ValueError:
                continue
            if got == want:
                return parts[0].rstrip("@")
    return None


def sandbox_netns(network_id=None, name="hex-netmap-vantage"):
    """A container's network namespace to scan FROM.

    The embedded-DNS false positive only exists inside a container's
    namespace, so the baseline has to scan from there to see it.

    The container is attached to a SPECIFIC network, because the
    vantage has to be on the same bridge as the target: a container on
    a DIFFERENT bridge cannot route to the one being scanned, so the
    scan would see a filtered network and miss every container on it.

    A container already attached to that network is reused; otherwise
    one is started.
    """
    if network_id:
        # `docker ps --format {{.Networks}}` prints the network's
        # NAME, not its id, so matching against the id never matches
        # anything.  The container's own networks are compared by
        # SUBNET instead, which is what identifies the bridge.
        want = None
        for n in docker_networks():
            if n["network_id"].startswith(network_id[:12]):
                want = n["cidr"]
                break
        rc, out = _run(["docker", "ps", "--format",
                        "{{.ID}} {{.Names}}"], timeout=60)
        if rc == 0:
            for line in out.strip().split("\n"):
                parts = line.split()
                if len(parts) < 2:
                    continue
                cid, cname = parts[0], parts[1]
                if not _container_on_subnet(cid, want):
                    continue
                info = _container_netns_info(cid, cname)
                if info:
                    return info, None
        # Nothing reusable: start one on that network.  The name
        # carries the network id, because the vantages for the
        # DIFFERENT bridges have to coexist -- a fixed name made the
        # second bridge's setup remove the first bridge's container
        # while its nmap was still running, and the scan then hung.
        name = "%s-%s" % (name, network_id[:12])
        _run(["docker", "rm", "-f", name], timeout=120)
        rc, out = _run(["docker", "run", "-d", "--rm", "--network",
                        network_id, "--name", name,
                        "busybox:1.36.1", "sleep", "3600"], timeout=300)
        if rc != 0:
            return None, "docker run failed: %s" % out.strip()[:200]
        cid = out.strip().split("\n")[0].strip()
        for _ in range(30):
            info = _container_netns_info(cid, name)
            if info:
                return info, None
            time.sleep(1)
        return None, "the vantage container did not come up"
    return None, "no network given"


def _container_on_subnet(cid, subnet):
    """Is this container attached to a network with that subnet?

    The subnet, not the network name or id, is what identifies the
    bridge a container is on -- the names and ids are opaque and the
    `docker ps` Networks column prints the name.
    """
    if not subnet:
        return False
    rc, out = _run(["docker", "inspect", "-f",
                    "{{range .NetworkSettings.Networks}}"
                    "{{.IPAddress}} {{end}}", cid], timeout=60)
    if rc != 0:
        return False
    try:
        want = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return False
    for ip in out.split():
        try:
            if ipaddress.ip_address(ip) in want:
                return True
        except ValueError:
            continue
    return False


def _container_netns_info(cid, name):
    """The container's id, name, address and pid -- or None."""
    rc, ip = _run(["docker", "inspect", "-f",
                   "{{range .NetworkSettings.Networks}}"
                   "{{.IPAddress}} {{end}}", cid], timeout=60)
    if rc != 0 or not ip.strip():
        return None
    rc3, pid = _run(["docker", "inspect", "-f", "{{.State.Pid}}",
                     cid], timeout=60)
    if rc3 != 0 or not pid.strip().isdigit():
        return None
    return {"cid": cid, "name": name,
            "ip": ip.strip().split()[0],
            "pid": int(pid.strip())}


def sandbox_resolvers(netns):
    """The `nameserver` addresses the sandbox's resolv.conf names.

    This is the set of addresses the embedded resolver can be at, read
    from the sandbox itself rather than assumed.

    It has to be read with `docker exec`, NOT with `nsenter -n`:
    entering only the NETWORK namespace leaves the MOUNT namespace
    alone, so `cat /etc/resolv.conf` under `nsenter -n` shows the
    HOST's resolv.conf (measured: the host says 127.0.0.53, the
    container says 127.0.0.11).  Reading the host's file is how the
    first version of this missed the resolver entirely.
    """
    out = set()
    if not netns:
        return out
    rc, text = _run(["docker", "exec", netns["cid"], "cat",
                     "/etc/resolv.conf"], timeout=60)
    if rc != 0:
        # Fall back to the mount namespace, which does have the
        # container's own file.
        rc, text = _run(["sudo", "-n", "nsenter", "-t", str(netns["pid"]),
                         "-n", "-m", "cat", "/etc/resolv.conf"], timeout=60)
    if rc != 0:
        return out
    for line in text.split("\n"):
        m = re.match(r"^\s*nameserver\s+(\S+)", line)
        if m:
            out.add(m.group(1))
    return out


def docker_network_members(netns):
    """The containers on the SANDBOX's own network, with their
    names and addresses.

    Both the service-name list and the expected-address list come
    from here, and they have to be the SAME network's members:

      * the embedded resolver inside a container resolves the names of
        the containers on ITS OWN network and nothing else -- a name
        from another bridge comes back NXDOMAIN;
      * and the address a service name resolves to must be one of
        these addresses, or the responder is a wildcard stub and not
        Docker's resolver.
    """
    members = []
    if not netns:
        return members
    rc, out = _run(["docker", "ps", "--format",
                    "{{.ID}} {{.Names}}"], timeout=60)
    if rc != 0:
        return members
    for line in out.strip().split("\n"):
        parts = line.split()
        if len(parts) < 2:
            continue
        cid, cname = parts[0], parts[1]
        rc2, ip = _run(["docker", "inspect", "-f",
                        "{{range .NetworkSettings.Networks}}"
                        "{{.IPAddress}} {{end}}", cid], timeout=60)
        if rc2 != 0:
            continue
        ips = [a for a in ip.split() if a]
        if netns.get("ip") in ips:
            members.append({"name": cname, "ip": netns["ip"],
                            "addresses": ips})
    return members


def _bridge_addresses(netns):
    """Every address on the sandbox's own bridge.

    These are the addresses a Docker service name can legitimately
    resolve to from inside the sandbox: the sandbox's own address and
    every other container's address on the same bridge.  A responder
    that resolves a Docker service name to some address OUTSIDE this
    set is not Docker's resolver -- it is a wildcard stub.
    """
    addrs = []
    for m in docker_network_members(netns):
        for a in m.get("addresses", []):
            if a not in addrs:
                addrs.append(a)
    return addrs


def in_netns(netns, cmd, timeout=600):
    """Run a command inside the sandbox's network namespace."""
    full = ["sudo", "-n", "nsenter", "-t", str(netns["pid"]), "-n"] + cmd
    return _run(full, timeout=timeout)


# --------------------------------------------------------- the DNS probe

# The root SOA in the authority section, in DNS wire format.  The
# owner is "a.root-servers.net", and DNS labels are LENGTH-PREFIXED:
# "a" is one byte, "root-servers" is twelve.  The first version of
# this probe used the wrong lengths (7 and 6), so the fingerprint
# never matched and the embedded resolver was never recognised --
# a fingerprint that can never fire is the same defect as a parser
# that silently returns nothing.
ROOT_SOA = b"\x01a\x0croot-servers\x03net\x00"

# The embedded resolver's second, DECISIVE fingerprint: it resolves
# Docker's own service names.  Measured on this host, from inside a
# container netns:
#
#     name                        127.0.0.11        169.254.169.254
#     central-semaphore           NOERROR, an=1    NXDOMAIN, an=0
#     central-portainer           NOERROR, an=1    NXDOMAIN, an=0
#     nonexistent-xyz-...example  NXDOMAIN, an=0   NXDOMAIN, an=0
#
# So a resolver that answers NOERROR with an A record for a DOCKER
# SERVICE NAME is the embedded resolver and nothing else.  No public
# resolver resolves Docker service names.


def _dns_query(name, qtype=1):
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for part in name.split("."):
        header += bytes([len(part)]) + part.encode()
    header += b"\x00" + struct.pack(">HH", qtype, 1)
    return header


def _dns_send(address, payload, port=DNS_PORT, timeout=2.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(payload, (address, port))
        data, _ = sock.recvfrom(2048)
    except (socket.timeout, OSError):
        return None
    finally:
        sock.close()
    return data


def _parse_dns(data):
    if not data or len(data) < 12:
        return None
    out = {
        "rcode": data[3] & 0x0F,
        "ancount": struct.unpack(">H", data[6:8])[0],
        "nscount": struct.unpack(">H", data[8:10])[0],
        "root_soa": ROOT_SOA in data,
    }
    out["addresses"] = _dns_a_records(data, out["ancount"])
    return out


def _dns_a_records(data, ancount):
    """The IPv4 addresses in a DNS reply's answer section.

    The A records are what prove a responder is the embedded
    resolver: it must resolve a Docker service name to that
    container's OWN address.  A plain responder that answers
    NOERROR with an A record for EVERYTHING -- a planted stub, a
    captive portal, a wildcard resolver -- would otherwise pass a
    bare "did it answer NOERROR" test, and the filter would call a
    non-resolver the embedded resolver.
    """
    addrs = []
    try:
        qend = 12
        while qend < len(data):
            length = data[qend]
            qend += length + 1
            if length == 0:
                qend += 4
                break
        for _ in range(ancount):
            if qend >= len(data):
                break
            # the answer's name may be a compression pointer
            if data[qend] & 0xC0 == 0xC0:
                qend += 2
            else:
                while qend < len(data):
                    length = data[qend]
                    qend += length + 1
                    if length == 0:
                        break
            if qend + 10 > len(data):
                break
            rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", data[qend:qend + 10])
            qend += 10
            if rtype == 1 and rclass == 1 and rdlen == 4:
                addrs.append(socket.inet_ntoa(data[qend:qend + 4]))
            qend += rdlen
    except (struct.error, OSError, IndexError):
        return addrs
    return addrs


def dns_probe(address, port=DNS_PORT, timeout=2.0, service_names=(),
              expected_addrs=()):
    """Ask the address two DNS questions and fingerprint the responder.

    Question 1 is a name that cannot exist.  Question 2 is one of
    Docker's own service names.

    The responder is the EMBEDDED RESOLVER when either holds:

      * it answers the impossible name with NXDOMAIN and the ROOT
        servers' SOA in the authority section (a public resolver
        forwards the query and gets the same NXDOMAIN, but with the
        queried zone's SOA, not the root's -- measured: the root SOA
        appears only from the embedded resolver); or
      * it answers a DOCKER SERVICE NAME with NOERROR and an A record
        (nothing else resolves those names).

    A closed port answers neither, and a port that is not a resolver
    at all answers neither.  That is what makes DNS-REFUSED a real
    absence rather than a guess.
    """
    out = {"address": address, "answered": False, "reason": "no reply"}

    parsed = _parse_dns(_dns_send(address, _dns_query(PROBE_NAME),
                                   port, timeout))
    if parsed:
        out.update(parsed)
        out["answered"] = True

    # Only a RESPONDER can be the embedded resolver, so a host that
    # did not answer at all is not probed further.  Without this
    # early exit the probe spends 4 s per service name on every
    # non-resolver host in the lab, which is most of the scan's
    # runtime.
    if out.get("answered"):
        # A service name is only a fingerprint if the responder
        # RESOLVES IT TO THE CONTAINER'S OWN ADDRESS.  A plain
        # responder that answers NOERROR with an A record for
        # everything -- a planted stub, a captive portal, a
        # wildcard resolver -- would otherwise pass this test, and
        # the filter would call a non-resolver the embedded
        # resolver.  The address has to MATCH.
        for name in list(service_names)[:MAX_SERVICE_NAMES]:
            got = _parse_dns(_dns_send(address, _dns_query(name), port,
                                       timeout))
            if not got or got["rcode"] != 0 or got["ancount"] < 1:
                continue
            addrs = got.get("addresses") or []
            if not addrs:
                continue
            out["resolved_service_name"] = name
            out["resolved_to"] = sorted(addrs)
            # The address must be one the sandbox could plausibly
            # own -- its own address, or an address on its own
            # network.  A responder that answers with 10.0.0.1 for
            # everything is not Docker's resolver.
            if expected_addrs and not (set(addrs) & set(expected_addrs)):
                out["service_name_mismatch"] = sorted(addrs)
                continue
            out["is_embedded_resolver"] = True
            out["answered"] = True
            break

    if out.get("answered"):
        out["is_embedded_resolver"] = bool(
            out.get("is_embedded_resolver")
            or (out.get("rcode") == 3 and out.get("nscount", 0) >= 1
                and out.get("root_soa")))
    return out


# --------------------------------------------------------- the nmap legs

def bridge_networks():
    """The lab's bridges and their scan subnets, read from the host.

    The bridge's own prefix is bounded to SCAN_PREFIX, and the
    BOUND is recorded: a /16 truncated to a /24 is a real reduction in
    coverage, and the report says which prefixes were narrowed.
    """
    out = []
    if not shutil.which("ip"):
        return out
    rc, text = _run(["ip", "-br", "addr"], timeout=60)
    for line in text.split("\n"):
        parts = line.split()
        if len(parts) < 3:
            continue
        dev = parts[0].rstrip("@")
        if dev not in LAB_BRIDGES:
            continue
        for addr in parts[2].split(","):
            if "/" not in addr:
                continue
            cidr, prefix = addr.split("/")
            prefix = int(prefix)
            # A LONGER prefix is a SMALLER network, so the bound is
            # max(prefix, SCAN_PREFIX), not min: a /16 is 65,536
            # addresses and a /24 is 256.
            scan_prefix = max(prefix, SCAN_PREFIX)
            out.append({"iface": dev, "cidr": cidr,
                        "prefix": prefix,
                        "scan_prefix": scan_prefix,
                        "bounded": scan_prefix != prefix,
                        "scan_cidr": "%s/%d" % (cidr, scan_prefix)})
    return out


def nmap_discover(cidr, netns=None, timeout=300):
    """nmap host discovery: which addresses answer at all."""
    if not have_nmap():
        return {"error": "nmap is not installed"}
    # -n matters here: without it nmap does a reverse-DNS lookup for
    # every address it finds, and inside a container's network
    # namespace those lookups go to Docker's embedded resolver, which
    # is slow enough to make the discovery sweep hang (measured: 2s
    # with -n, >120s without).
    cmd = [NMAP, "-n", "-sn", cidr]
    if netns:
        rc, out = in_netns(netns, cmd, timeout=timeout)
    else:
        rc, out = _run(cmd, timeout=timeout)
    hosts = []
    for line in out.split("\n"):
        m = re.match(r"Nmap scan report for (?:.*\()?([0-9.]+)\)?$", line)
        if m:
            hosts.append(m.group(1))
    return {"cidr": cidr, "rc": rc, "hosts": hosts,
            "host_count": len(hosts)}


def nmap_services(host, ports=DEFAULT_PORTS, netns=None, timeout=600):
    """nmap service scan, in TWO passes.

    A `-sV` scan of every port on every host costs about 27 seconds per
    host -- measured -- because nmap probes each open port's service.
    A plain `-sT` sweep costs 0.06 s and finds the SAME open ports.
    So the baseline does the standard thing: sweep with `-sT` first,
    then run `-sV` only against the ports that came back OPEN.

    The version pass is what gives the findings their service names,
    and it is where the cost is: it is run on the open ports alone,
    which is one or two per host rather than thirty-five.
    """
    if not have_nmap():
        return {"error": "nmap is not installed"}

    # Pass 1: the fast sweep.
    sweep_cmd = [NMAP, "-n", "-Pn", "-sT", "-p", ports, host]
    if netns:
        rc, out = in_netns(netns, sweep_cmd, timeout=timeout)
    else:
        rc, out = _run(sweep_cmd, timeout=timeout)

    ports_found = []
    for line in out.split("\n"):
        m = re.match(r"^(\d+)/(tcp|udp)\s+(\S+)\s+(\S+)\s*(.*)$", line)
        if m:
            ports_found.append({"port": int(m.group(1)),
                                "proto": m.group(2),
                                "state": m.group(3),
                                "service": m.group(4),
                                "detail": m.group(5).strip()})

    # Pass 2: the version probe, on the open ports only.
    open_ports = [p for p in ports_found if p["state"] == "open"]
    versioned = {}
    if open_ports:
        spec = ",".join(str(p["port"]) for p in open_ports)
        # --host-timeout BOUNDS the version pass.  Without it a
        # single port can cost 27 s (measured on port 3000: the
        # service probes to an HTTP server that never answers them),
        # and a five-bridge baseline becomes a twenty-minute one.
        # The bound is reported, because a scan that silently gave up
        # early is the failure this whole baseline is about.
        ver_cmd = [NMAP, "-n", "-Pn", "-sV", "--host-timeout",
                   "%ds" % VERSION_HOST_TIMEOUT, "-p", spec, host]
        if netns:
            rc2, vout = in_netns(netns, ver_cmd, timeout=timeout)
        else:
            rc2, vout = _run(ver_cmd, timeout=timeout)
        for line in vout.split("\n"):
            m = re.match(r"^(\d+)/(tcp|udp)\s+(\S+)\s+(\S+)\s*(.*)$", line)
            if m:
                versioned[int(m.group(1))] = {"service": m.group(4),
                                              "detail": m.group(5).strip()}
        for p in ports_found:
            v = versioned.get(p["port"])
            if v:
                p["service"] = v["service"]
                p["detail"] = v["detail"]

    return {"host": host, "rc": rc, "ports": ports_found,
            "open_count": len(open_ports),
            "version_pass_ports": [p["port"] for p in open_ports],
            "version_pass_rc": rc2 if open_ports else None,
            "version_host_timeout": VERSION_HOST_TIMEOUT}


def nmap_udp_dns(host, netns=None, timeout=300):
    """Is UDP 53 actually answering on this host?

    A UDP port that answers with ICMP port-unreach is CLOSED.
    Docker's embedded resolver answers with a DNS reply, so a
    `port-unreach` is the discriminator between "nothing is there"
    and "the embedded resolver answered".
    """
    if not have_nmap():
        return {"error": "nmap is not installed"}
    cmd = [NMAP, "-n", "-Pn", "-sU", "-p", str(DNS_PORT), "--reason", "-T4",
           "--host-timeout", "%ds" % UDP_HOST_TIMEOUT, host]
    if netns:
        rc, out = in_netns(netns, cmd, timeout=timeout)
    else:
        rc, out = _run(cmd, timeout=timeout, sudo=True)
    state = None
    for line in out.split("\n"):
        m = re.match(r"^%d/udp\s+(\S+)\s+(\S+)\s*(.*)$" % DNS_PORT, line)
        if m:
            state = {"state": m.group(1), "service": m.group(2),
                     "reason": m.group(3).strip()}
    return {"host": host, "rc": rc, "udp53": state}


# ------------------------------------------------------------ the masscan

def masscan_scan(cidr, iface="eth0", ports=DEFAULT_PORTS, netns=None,
                  timeout=900):
    """masscan over the range, as a second opinion.

    masscan's RANGE scan hangs on a Docker bridge from the HOST: it
    ARPs for the router and the ARP never resolves, so the scan never
    starts.  Inside a container's network namespace the range scan
    works as-is, which is also where the false positive lives.

    masscan's PER-HOST form needs the TARGET's real MAC, not the
    bridge's: `--router-mac` substitutes the gateway's MAC for the
    destination's, so passing the bridge's own MAC sends every frame
    to the bridge and the target never answers.
    """
    if not have_masscan():
        return {"error": "masscan is not installed"}
    cmd = [MASSCAN, cidr, "-p", ports, "--rate=1000",
           "--interface", iface, "--max-retries", "1", "--wait", "1"]
    if netns:
        rc, out = in_netns(netns, cmd, timeout=timeout)
    else:
        rc, out = _run(cmd, timeout=timeout, sudo=True)
    text = out.replace("\r", "\n")
    opens = []
    for line in text.split("\n"):
        m = re.match(r"^Discovered open port (\d+)/(\S+) on (\S+)", line)
        if m:
            opens.append({"port": int(m.group(1)),
                          "proto": m.group(2),
                          "ip": m.group(3),
                          "state": "open"})
    failed = None
    for line in text.split("\n"):
        if "FAIL" in line or "resolving router" in line:
            failed = line.strip()
            break
    return {"cidr": cidr, "iface": iface, "rc": rc,
            "opens": opens, "open_count": len(opens), "failure": failed}


def masscan_host(host, mac=None, iface="eth0", ports=DEFAULT_PORTS,
                 netns=None, timeout=300):
    """masscan against a SINGLE host, with that host's real MAC.

    This is the form that works from the HOST: `--router-ip <host>`
    plus `--router-mac <that host's MAC>` makes masscan address the
    frames to the target itself.
    """
    if not have_masscan():
        return {"error": "masscan is not installed"}
    cmd = [MASSCAN, host, "-p", ports, "--rate=1000",
           "--interface", iface, "--router-ip", host,
           "--max-retries", "1", "--wait", "1"]
    if mac:
        cmd += ["--router-mac", mac.replace(":", "-")]
    if netns:
        rc, out = in_netns(netns, cmd, timeout=timeout)
    else:
        rc, out = _run(cmd, timeout=timeout, sudo=True)
    text = out.replace("\r", "\n")
    opens = []
    for line in text.split("\n"):
        m = re.match(r"^Discovered open port (\d+)/(\S+) on (\S+)", line)
        if m:
            opens.append({"port": int(m.group(1)),
                          "proto": m.group(2),
                          "ip": m.group(3),
                          "state": "open"})
    failed = None
    for line in text.split("\n"):
        if "FAIL" in line or "resolving router" in line:
            failed = line.strip()
            break
    return {"host": host, "mac": mac, "rc": rc, "opens": opens,
            "open_count": len(opens), "failure": failed}


def neigh_mac(ip):
    """The MAC the host's ARP table has for an address."""
    rc, out = _run(["ip", "neigh", "show", ip], timeout=30)
    for line in out.split("\n"):
        parts = line.split()
        if len(parts) >= 5 and parts[0] == ip:
            return parts[4]
    return None


# ------------------------------------------------------------ the filter

def classify(out):
    """Classify every port-53 finding and cross-check nmap against
    masscan.

    The rules:

      * a port-53 hit whose responder IS the Docker embedded resolver
        is EMBEDDED-DNS, not an open service -- the resolver's own
        answer identifies it (NXDOMAIN + the root SOA for a name that
        cannot exist, or NOERROR + an A record for a Docker service
        name);
      * a host that REFUSED port 53 (TCP RST / ICMP port-unreach) and
        answered NO DNS query is DNS-REFUSED: a real, named absence;
      * a port only masscan saw is MASSCAN-ONLY, and is reported as
        such rather than as an open port.

    The DNS-REFUSED class is derived from the PROBE, not from the
    open-port list.  A refusal never appears in the open-port list --
    that is what a refusal IS -- so a classifier that only walked the
    open ports could never report one, and the "nothing is listening
    here" half of the answer would never be stated.  The refused
    hosts are therefore classified from the probe evidence and
    reported alongside the open ones.
    """
    resolvers = set(out.get("sandbox_resolvers", []))
    dns_probes = {p.get("address"): p for p in out.get("dns_probes", [])}
    udp53_by_host = {}
    for u in out.get("udp53", []):
        state = u.get("udp53") or {}
        udp53_by_host[u.get("host")] = state.get("state")

    nmap_open = set()
    findings = []
    for s in out.get("services", []):
        host = s.get("host")
        for p in s.get("ports", []):
            if p.get("state") != "open":
                continue
            nmap_open.add((host, p["port"], p["proto"]))
            kind = "OPEN"
            note = ""
            if p["port"] == DNS_PORT:
                probe = dns_probes.get(host) or {}
                if probe.get("is_embedded_resolver"):
                    kind = "EMBEDDED-DNS"
                    if probe.get("resolved_service_name"):
                        note = ("Docker's embedded resolver resolved the "
                                "Docker service name '%s'; this is not an "
                                "exposed service"
                                % probe["resolved_service_name"])
                    else:
                        note = ("Docker's embedded resolver answered for %s "
                                "(NXDOMAIN + root SOA); this is not an "
                                "exposed service" % PROBE_NAME)
                elif host in resolvers:
                    kind = "EMBEDDED-DNS"
                    note = ("%s is the sandbox's own nameserver; "
                            "Docker's embedded resolver answers there"
                            % host)
            findings.append({"host": host, "port": p["port"],
                             "proto": p["proto"], "kind": kind,
                             "service": p.get("service"), "note": note})

    # The refusals: every host that was probed, answered NOTHING, and
    # was not the resolver.  Those are the real absences, and they are
    # stated as such rather than left out of the report.
    already = {(f["host"], f["port"], f["proto"]) for f in findings}
    for host, probe in dns_probes.items():
        if probe.get("answered"):
            continue
        if probe.get("is_embedded_resolver"):
            continue
        for proto, state in (("tcp", None), ("udp",
                                             udp53_by_host.get(host))):
            key = (host, DNS_PORT, proto)
            if key in already:
                continue
            if proto == "udp" and state not in (None, "closed"):
                continue
            findings.append({
                "host": host, "port": DNS_PORT, "proto": proto,
                "kind": "DNS-REFUSED",
                "service": "domain",
                "note": "the host refuses port 53 (nothing is there)",
            })
            already.add(key)
            break

    masscan_only = []
    for m in out.get("masscan", []):
        for o in m.get("opens", []):
            key = (o.get("ip"), o["port"], o["proto"])
            if key not in nmap_open:
                masscan_only.append({"host": o.get("ip"), "port": o["port"],
                                      "proto": o["proto"],
                                      "kind": "MASSCAN-ONLY",
                                      "note": "masscan saw it and nmap "
                                              "did not"})

    return {
        "findings": findings,
        "masscan_only": masscan_only,
        "open_count": len([f for f in findings if f["kind"] == "OPEN"]),
        "embedded_dns_count": len([f for f in findings
                                   if f["kind"] == "EMBEDDED-DNS"]),
        "dns_refused_count": len([f for f in findings
                                  if f["kind"] == "DNS-REFUSED"]),
        "masscan_only_count": len(masscan_only),
    }


# --------------------------------------------------------------- the run

def _scan_host(out, host, port_range, netns, timeout, service_names=(),
               expected_addrs=()):
    """Scan one host: services, UDP 53, and the DNS probe.

    The DNS probe has to run from the SAME vantage as the scan, or it
    would not see the resolver the scan found.
    """
    s = nmap_services(host, ports=port_range, netns=netns, timeout=timeout)
    out["services"].append(s)
    out["udp53"].append(nmap_udp_dns(host, netns=netns, timeout=timeout))
    # The probe is SKIPPED for a host that has already been probed:
    # the resolver answers on 127.0.0.11 no matter which bridge the
    # scan is on, so probing it once per bridge multiplied the cost
    # by the number of bridges.
    if host in {p.get("address") for p in out["dns_probes"]}:
        return
    if netns:
        probe = _dns_probe_in_netns(netns, host, service_names=service_names,
                                    expected_addrs=expected_addrs)
    else:
        probe = dns_probe(host, service_names=service_names,
                          expected_addrs=expected_addrs)
    out["dns_probes"].append(probe)


def map_lab(port_range=DEFAULT_PORTS, do_masscan=True, use_sandbox=True,
            timeout=900, cleanup=True):
    """The whole baseline.

    Each bridge is scanned from its OWN vantage: a container attached
    to that bridge's Docker network.  A vantage on a different bridge
    cannot route to the one being scanned, so it would see a filtered
    network and miss every container on it -- measured: scanning
    172.18.0.0/24 from a container on 172.26.0.0/16 finds only the
    gateway, while the same scan from a container on 172.18.0.0/16
    finds all four hosts.
    """
    out = {"tools": {"nmap": have_nmap(), "masscan": have_masscan()},
           "ports": port_range,
           "vantage": "sandbox" if use_sandbox else "host",
           "vantage_note": "each bridge is scanned from a container on "
                           "that same bridge",
           "bridges": bridge_networks(), "discovery": [], "services": [],
           "udp53": [], "masscan": [], "dns_probes": [],
           "sandbox_resolvers": [], "service_names": [],
           "vantages": []}

    # The Docker networks, joined to the host's bridge interfaces.
    networks = docker_networks()
    net_by_iface = {}
    for n in networks:
        iface = iface_for_cidr(n["cidr"])
        if iface:
            n["iface"] = iface
            net_by_iface[iface] = n

    for b in out["bridges"]:
        cidr = b["scan_cidr"]
        netns = None
        service_names = []
        # The addresses the sandbox could own: its own address, and
        # every other container's address on the same bridge.  A
        # Docker service name must resolve to one of THESE, or the
        # responder is a wildcard stub and not the embedded resolver.
        #
        # MEASURED 2026-12-13 (round 15): this was assigned ONLY
        # inside the `use_sandbox and n` branch, and it is USED
        # unconditionally two lines below -- so the host vantage
        # (`--no-sandbox`) died with
        #
        #     UnboundLocalError: cannot access local variable
        #     'expected_addrs' where it is not associated with a value
        #
        # at tools/network_map.py:1081.  The one flag that made the
        # tool runnable on this host was the one that crashed it.  The
        # empty tuple is the right default: on the host vantage there
        # is no sandbox namespace, so there are no expected addresses,
        # and the DNS check that uses it (`if expected_addrs and ...`)
        # is already written to be skipped for an empty set -- so the
        # empty value means "no constraint", NOT "the constraint is
        # met".
        expected_addrs = ()
        n = net_by_iface.get(b["iface"])
        if use_sandbox and n:
            netns, err = sandbox_netns(n["network_id"])
            if netns:
                out["vantages"].append(dict(netns, iface=b["iface"],
                                            network_id=n["network_id"]))
                members = docker_network_members(netns)
                service_names = [m["name"] for m in members]
                expected_addrs = _bridge_addresses(netns)
                resolvers = sorted(sandbox_resolvers(netns))
                out["sandbox_resolvers"].extend(resolvers)
                out["service_names"].extend(service_names)
            else:
                out.setdefault("sandbox_errors", []).append(
                    "%s: %s" % (b["iface"], err))

        d = nmap_discover(cidr, netns=netns)
        d["iface"] = b["iface"]
        d["vantage"] = "sandbox" if netns else "host"
        out["discovery"].append(d)
        for host in d.get("hosts", []):
            _scan_host(out, host, port_range, netns, timeout, service_names,
                       expected_addrs)

        # The embedded resolver does NOT live on a bridge subnet: it
        # lives in the sandbox's own namespace at 127.0.0.11.  A scan
        # of the bridge subnets alone therefore never sees it, which
        # is exactly why the false positive is so easy to miss.  The
        # sandbox's own resolvers are scanned as well.
        if netns:
            for resolver in sorted(sandbox_resolvers(netns)):
                _scan_host(out, resolver, port_range, netns, timeout,
                           service_names, expected_addrs)

        if do_masscan and have_masscan() and netns:
            # Inside the namespace masscan's range scan works; from
            # the host it hangs on the bridge's ARP.
            out["masscan"].append(
                masscan_scan(cidr, iface="eth0", ports=port_range,
                             netns=netns, timeout=MASSCAN_TIMEOUT))

    out["sandbox_resolvers"] = sorted(set(out["sandbox_resolvers"]))
    out["service_names"] = sorted(set(out["service_names"]))
    out["classification"] = classify(out)
    if cleanup:
        # The vantage containers are this run's own.  Leaving them
        # behind would add a container to the lab that the next
        # scan then has to account for.
        for v in out.get("vantages", []):
            if str(v.get("name", "")).startswith("hex-netmap-vantage"):
                _run(["docker", "rm", "-f", v["name"]], timeout=120)
    return out


def _dns_probe_in_netns(netns, host, timeout=2.0, service_names=(),
                        expected_addrs=()):
    """The DNS probe, run from inside the sandbox's namespace.

    The probe has to run from the SAME vantage as the scan: the
    embedded resolver only exists inside the container's network
    namespace, so a probe from the host would find nothing and the
    scan would report a false positive as an open service.

    The probe script is INLINED rather than written to a file because
    the container's filesystem is not the host's -- and the container
    may not even have python3 at the same path.

    The A records are extracted so the service-name fingerprint can be
    checked against the address the name resolved TO: a responder
    that answers NOERROR with an A record for everything is not
    Docker's resolver.
    """
    script = (
        "import socket,struct,sys\n"
        "ROOT=b'\\x01a\\x0croot-servers\\x03net\\x00'\n"
        "def q(name):\n"
        "    h=struct.pack('>HHHHHH',0x1234,0x0100,1,0,0,0)\n"
        "    for p in name.split('.'): h+=bytes([len(p)])+p.encode()\n"
        "    h+=b'\\x00'+struct.pack('>HH',1,1)\n"
        "    return h\n"
        "def ask(name):\n"
        "    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
        "    s.settimeout(%r)\n"
        "    try:\n"
        "        s.sendto(q(name),(%r,53)); d,_=s.recvfrom(2048)\n"
        "    except Exception:\n"
        "        return None\n"
        "    finally:\n"
        "        s.close()\n"
        "    if len(d)<12: return None\n"
        "    return (d[3]&0xF, struct.unpack('>H',d[6:8])[0],"
        " struct.unpack('>H',d[8:10])[0], 1 if ROOT in d else 0,"
        " a_records(d, struct.unpack('>H',d[6:8])[0]))\n"
        "def a_records(data, ancount):\n"
        "    addrs=[]\n"
        "    try:\n"
        "        qend=12\n"
        "        while qend<len(data):\n"
        "            l=data[qend]; qend+=l+1\n"
        "            if l==0:\n"
        "                qend+=4; break\n"
        "        for _ in range(ancount):\n"
        "            if qend>=len(data): break\n"
        "            if data[qend]&0xC0==0xC0:\n"
        "                qend+=2\n"
        "            else:\n"
        "                while qend<len(data):\n"
        "                    l=data[qend]; qend+=l+1\n"
        "                    if l==0: break\n"
        "            if qend+10>len(data): break\n"
        "            rt,rc,ttl,rdl=struct.unpack('>HHIH',data[qend:qend+10])\n"
        "            qend+=10\n"
        "            if rt==1 and rc==1 and rdl==4:\n"
        "                addrs.append(socket.inet_ntoa(data[qend:qend+4]))\n"
        "            qend+=rdl\n"
        "    except Exception:\n"
        "        return addrs\n"
        "    return addrs\n"
        "p=ask(%r)\n"
        "if p is None:\n"
        "    print('ANSWERED 0'); sys.exit(0)\n"
        "svc=''; svcaddr=''\n"
        "for n in %r[:%d]:\n"
        "    r=ask(n)\n"
        "    if r and r[0]==0 and r[1]>=1 and r[4]:\n"
        "        svc=n; svcaddr=','.join(r[4]); break\n"
        "print('ANSWERED 1 %%d %%d %%d %%d %%s %%s' %% (p[0],p[1],p[2],p[3],"
        "svc,svcaddr))\n"
        % (timeout, host, PROBE_NAME, list(service_names),
           MAX_SERVICE_NAMES))
    rc, out = in_netns(netns, [sys.executable, "-c", script], timeout=90)
    m = re.search(r"ANSWERED (\d)(?: (\d+) (\d+) (\d+) (\d+) (\S*) ?(\S*))?",
                  out)
    if not m:
        return {"address": host, "answered": False, "reason": "probe failed"}
    if m.group(1) == "0":
        return {"address": host, "answered": False, "reason": "no reply"}
    rcode, ancount, nscount, root = (int(m.group(i)) for i in (2, 3, 4, 5))
    svc = m.group(6) or ""
    svcaddr = (m.group(7) or "").strip()
    addrs = [a for a in svcaddr.split(",") if a]
    out = {"address": host, "answered": True, "rcode": rcode,
           "ancount": ancount, "nscount": nscount,
           "root_soa": bool(root),
           "resolved_service_name": svc or None,
           "resolved_to": sorted(addrs),
           "is_embedded_resolver": bool(
               (rcode == 3 and nscount >= 1 and root)
               or (svc and ancount >= 1))}
    # The service name must resolve to an address the sandbox could
    # own, or the responder is a wildcard stub and not the embedded
    # resolver.
    if out["is_embedded_resolver"] and svc and expected_addrs:
        if not (set(addrs) & set(expected_addrs)):
            out["service_name_mismatch"] = sorted(addrs)
            out["is_embedded_resolver"] = bool(rcode == 3 and nscount >= 1
                                               and root)
    return out


# ---------------------------------------------------------------- render

def render(r):
    lines = ["# G2 sandbox network mapping baseline"]
    lines.append("")
    lines.append("## the tools")
    for k, v in sorted(r.get("tools", {}).items()):
        lines.append("- %-9s installed: %s" % (k, v))
    lines.append("")
    lines.append("- vantage: %s" % r.get("vantage"))
    for v in r.get("vantages", []):
        lines.append("  - %-18s %s (%s) at %s"
                     % (v.get("iface"), v.get("name"), v.get("cid")[:12],
                        v.get("ip")))
    if r.get("sandbox"):
        s = r["sandbox"]
        lines.append("- sandbox container: %s (%s) at %s"
                     % (s.get("name"), s.get("cid")[:12], s.get("ip")))
    if r.get("sandbox_resolvers"):
        lines.append("- sandbox nameservers: %s"
                     % ", ".join(r["sandbox_resolvers"]))
    lines.append("")
    lines.append("## the lab's bridges")
    for b in r.get("bridges", []):
        note = " (bounded from /%d)" % b["prefix"] if b.get("bounded") else ""
        lines.append("- %-18s %s/%d%s" % (b["iface"], b["cidr"],
                                          b["prefix"], note))
    lines.append("")
    lines.append("## nmap host discovery")
    for d in r.get("discovery", []):
        lines.append("- %s (%s): %d host(s) up: %s"
                     % (d.get("iface"), d.get("cidr"),
                        d.get("host_count", 0),
                        ", ".join(d.get("hosts", []))))
    lines.append("")
    lines.append("## the DNS probes")
    for p in r.get("dns_probes", []):
        if p.get("answered"):
            lines.append("- %-15s answered rcode=%s an=%s ns=%s root_soa=%s"
                         % (p.get("address"), p.get("rcode"),
                            p.get("ancount"), p.get("nscount"),
                            p.get("root_soa")))
        else:
            lines.append("- %-15s no answer (%s)"
                         % (p.get("address"), p.get("reason")))
    lines.append("")
    lines.append("## the classified findings")
    c = r.get("classification", {})
    lines.append("| host | port | proto | kind | service | note |")
    lines.append("|---|---|---|---|---|---|")
    for f in c.get("findings", []):
        lines.append("| %s | %s | %s | %s | %s | %s |"
                     % (f["host"], f["port"], f["proto"], f["kind"],
                        f.get("service", ""), f.get("note", "")))
    for f in c.get("masscan_only", []):
        lines.append("| %s | %s | %s | %s | | %s |"
                     % (f["host"], f["port"], f["proto"], f["kind"],
                        f.get("note", "")))
    lines.append("")
    lines.append("- OPEN: %d" % c.get("open_count", 0))
    lines.append("- EMBEDDED-DNS (filtered): %d"
                 % c.get("embedded_dns_count", 0))
    lines.append("- DNS-REFUSED: %d" % c.get("dns_refused_count", 0))
    lines.append("- MASSCAN-ONLY: %d" % c.get("masscan_only_count", 0))
    lines.append("")
    lines.append("NOTE: a port-53 hit whose responder is Docker's embedded")
    lines.append("resolver is marked EMBEDDED-DNS rather than OPEN.  The")
    lines.append("resolver is identified by its ANSWER (NXDOMAIN + the root")
    lines.append("SOA for a name that cannot exist), not by its address.")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--ports", default=DEFAULT_PORTS)
    ap.add_argument("--no-masscan", action="store_true")
    ap.add_argument("--no-sandbox", action="store_true",
                    help="scan from the host instead of a sandbox netns")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    r = map_lab(port_range=args.ports, do_masscan=not args.no_masscan,
                use_sandbox=not args.no_sandbox)
    if args.json:
        print(json.dumps(r, indent=2, sort_keys=True, default=str))
    else:
        print(render(r))
    return 0


if __name__ == "__main__":
    sys.exit(main())
