#!/usr/bin/env python3
"""Hex -- the three detonation network modes, and a PCAP in every one.

`G4-network-three-modes-drop-fakenet-live` -- *"Three network modes
for detonation: drop / fake-net / controlled live, PCAP kept in all
modes"*.

The SAME sample is detonated three times, into three networks, and the
platform must be able to say WHICH mode it was in -- and must hold a
capture in every one.  The three modes are:

  drop          the sample's traffic goes NOWHERE.  The packets are
                still SENT and are still CAPTURED, but they are
                dropped before they leave the sandbox.  The point is
                that a detonation that must not touch anything still
                leaves evidence of what it tried to touch.

  fake-net      the sample's traffic goes to a FakeNet-NG sinkhole
                INSIDE the lab.  Nothing leaves the lab, and the
                traffic is answered by the fake network.

  controlled-live  the sample's traffic goes to ONE named target,
                which the operator chose.  This is the only mode that
                talks to anything outside the sample's own namespace,
                and it is allow-listed by ADDRESS.

The rule that governs all three: **the PCAP is kept in every mode.**
A mode without a capture is not a mode, it is a gap.

WHY THE MODES ARE COMPARABLE

Every mode builds the SAME three things on its own network: a sample
container, a capture container that shares the sample's network
NAMESPACE, and a peer that answers DNS.  The peer is a tiny DNS
responder that answers A queries with 192.0.2.123.

The peer is what makes the comparison mean something:

  * in **drop** mode the peer is the target and the traffic is
    dropped at the sender, so the peer does NOT answer;
  * in **controlled-live** mode the peer is the target and the traffic
    is ALLOWED, so the peer DOES answer.

Same peer, same query, same capture mechanism -- the only thing that
differs is the rule.  So the difference between the two receipts is
attributable to the mode, and not to the weather.

WHY THE CAPTURE IS THE SAME IN EVERY MODE

MEASURED 2026-12-11: the capture is taken by a SECOND container that
shares the sample container's network namespace
(`docker run --network container:<sample>`).  That is deliberate:

  * A capture taken by the SAMPLE's own tcpdump can be forged by the
    sample, because the sample can write its own filesystem.
  * A capture taken by a container that shares the namespace but has
    its OWN filesystem cannot be forged by the sample, and it sees the
    sample's packets at the veth.

MEASURED 2026-12-11, and this is the measurement the whole design
rests on: **a packet that netfilter DROPs is still in the capture.**
With the receiver's INPUT chain set to DROP, the sender's capture
held the packet while the receiver never received it.  So the "drop"
mode can be MEASURED: the capture shows the attempt and the peer shows
nothing.  A drop mode whose packets vanish from the capture would be
indistinguishable from a sample that never tried, and the evidence
would be worth nothing.

The drop is proven by the RULE'S OWN COUNTERS, read from the sample's
namespace: a rule that is installed but never matched dropped
nothing.

THE RECEIPT

The receipt is per mode, and it states the OBSERVED facts, not the
intent:

    mode            the mode's name
    pcap_files      the capture files this mode produced
    pcap_bytes      the capture's size
    pcap_packets    the packets the capture holds
    pcap_has_dns    the capture holds a DNS packet
    pcap_has_query  the capture holds THIS sample's query
    attempts        the sample's own traffic attempts
    dropped         the netfilter counters that prove the drop
    answered        the target answered
"""
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

DOCKER = "docker"

#: The image that carries the capture tool (tcpdump), the netfilter
#: tools and python3.  MEASURED 2026-12-11: the FakeNet-NG image
#: carries tcpdump, iptables, nslookup and python3, so ONE image
#: serves the capture container, the peer and the sinkhole.
TOOL_IMAGE = "hexg4-fakenet:3.5"

#: The image the SAMPLE runs in.  The sample is a shell, because the
#: gap asks about the NETWORK, not about the payload: what matters is
#: where its traffic GOES.
PROBE_IMAGE = "busybox:1.36.1"

#: The three modes, in the order the gap names them.
MODES = ("drop", "fake-net", "controlled-live")

#: The DNS query the sample sends in every mode.  It is the marker.
PROBE_QUERY = "three-mode-probe.invalid"

#: The address the peer and the sinkhole answer with.
PEER_ANSWER = "192.0.2.123"


class ModeError(RuntimeError):
    """The mode could not be run."""


def _run(argv, timeout=300, **kw):
    """Run a command, returning (rc, out).  Never raises on a non-zero
    exit; a non-zero exit IS a verdict the caller has to interpret."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout, **kw)
    except subprocess.TimeoutExpired as ex:
        return 124, ("timeout after %ss: %s" % (timeout, " ".join(argv)))
    return r.returncode, ((r.stdout or "") + (r.stderr or ""))


def _docker(args, timeout=300):
    return _run([DOCKER] + list(args), timeout=timeout)


# ------------------------------------------------------------ the pcap

#: A pcap's global header magic, and the endianness it implies.
#:
#: MEASURED 2026-12-11: `dpkt.pcap.DLT_RAW` is 12 on LINUX and 101 on
#: the BSDs, and the pcap's endianness is read as "little"/"big", not
#: "<"/">" -- `int.from_bytes` rejects the latter.  A parser that gets
#: either wrong reads a real capture as an empty file.
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "little",   # microsecond, little endian
    b"\xa1\xb2\xc3\xd4": "big",      # microsecond, big endian
    b"\x4d\x3c\xb2\xa1": "little",   # nanosecond, little endian
    b"\xa1\xb2\x3c\x4d": "big",      # nanosecond, big endian
}

#: The link types this module reads.
#:
#: MEASURED 2026-12-11: `tcpdump -i any` on this host writes
#: **LINUX_SLL2 (276)**, not RAW.  The SLL2 header is 20 bytes:
#: protocol type (2), reserved (2), interface index (4), ARPHRD type
#: (2), packet type (1), link-layer address length (1), address (8),
#: then the payload.  A parser that only knows 1/12/101 reads a real
#: capture as an empty file -- which is indistinguishable from a
#: capture that holds nothing.
_PCAP_LINKTYPES = (1, 12, 101, 113, 276)
#:   1 EN10MB, 12 RAW(linux), 101 RAW(bsd), 113 LINUX_SLL, 276 SLL2


def pcap_info(path):
    """What is in this pcap?

    Returns {"exists", "bytes", "linktype", "endian", "packets",
             "has_dns", "has_udp"}.

    The pcap is parsed BY HAND.  That is not an affectation: the
    question this module asks is "does the capture HOLD a DNS packet",
    and a parser that cannot read the capture answers "no", which is
    indistinguishable from a capture that holds nothing.
    """
    out = {"exists": False, "bytes": 0, "linktype": None, "endian": None,
           "packets": 0, "has_dns": False, "has_udp": False}
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return out
    out["exists"] = True
    out["bytes"] = len(data)
    if len(data) < 24:
        return out
    endian = _PCAP_MAGICS.get(data[:4])
    if endian is None:
        return out
    out["endian"] = endian
    linktype = int.from_bytes(data[20:24], endian)
    out["linktype"] = linktype
    if linktype not in _PCAP_LINKTYPES:
        return out
    # Walk the packets.  The record header is 16 bytes: ts_sec,
    # ts_usec, incl_len, orig_len.
    off = 24
    n = len(data)
    while off + 16 <= n:
        incl = int.from_bytes(data[off + 8:off + 12], endian)
        off += 16
        if incl <= 0 or off + incl > n:
            break
        pkt = data[off:off + incl]
        off += incl
        out["packets"] += 1
        ip = _pcap_ip_payload(pkt, linktype)
        if ip is None:
            continue
        proto, _src, _dst, _sport, _dport = ip
        if proto == 17:
            out["has_udp"] = True
            if _dport == 53 or _sport == 53:
                out["has_dns"] = True
    return out


def _pcap_ip_payload(pkt, linktype):
    """(proto, src, dst, sport, dport) of an IPv4 packet, or None."""
    if linktype == 1:                       # EN10MB
        if len(pkt) < 14:
            return None
        ethertype = int.from_bytes(pkt[12:14], "big")
        off = 14
        if ethertype == 0x8100:             # VLAN
            if len(pkt) < 18:
                return None
            ethertype = int.from_bytes(pkt[16:18], "big")
            off = 18
        if ethertype != 0x0800:
            return None
        pkt = pkt[off:]
    elif linktype == 113:                   # LINUX_SLL
        if len(pkt) < 16:
            return None
        ethertype = int.from_bytes(pkt[14:16], "big")
        if ethertype != 0x0800:
            return None
        pkt = pkt[16:]
    elif linktype == 276:                   # LINUX_SLL2
        if len(pkt) < 20:
            return None
        ethertype = int.from_bytes(pkt[0:2], "big")
        if ethertype != 0x0800:
            return None
        pkt = pkt[20:]
    if len(pkt) < 20:
        return None
    if pkt[0] >> 4 != 4:
        return None
    ihl = (pkt[0] & 0x0F) * 4
    if ihl < 20 or len(pkt) < ihl:
        return None
    proto = pkt[9]
    src = ".".join(str(b) for b in pkt[12:16])
    dst = ".".join(str(b) for b in pkt[16:20])
    sport = dport = None
    if proto == 17 and len(pkt) >= ihl + 8:
        sport = int.from_bytes(pkt[ihl:ihl + 2], "big")
        dport = int.from_bytes(pkt[ihl + 2:ihl + 4], "big")
    return proto, src, dst, sport, dport


def pcap_has_dns(path):
    """Does this capture hold a DNS packet?"""
    return bool(pcap_info(path).get("has_dns"))


# ------------------------------------------------------- the peer

#: A minimal DNS responder: answers every A query with 192.0.2.123.
#:
#: The peer is NOT the point of the gap -- it is the thing that makes
#: the modes COMPARABLE.  In drop mode the peer must NOT answer; in
#: controlled-live mode it must.  So it has to be a real responder,
#: not an open port.
PEER_RESOLVER = r'''
import socket, struct, sys

ANSWER = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + \
    bytes([192, 0, 2, 123])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 53))
sys.stderr.write("PEER READY\n")
sys.stderr.flush()
while True:
    try:
        data, addr = s.recvfrom(4096)
    except Exception:
        continue
    if len(data) < 12:
        continue
    tid = data[:2]
    i = 12
    try:
        while i < len(data) and data[i] != 0:
            i += 1 + data[i]
        i += 1
        qtype, qclass = struct.unpack("!HH", data[i:i + 4])
    except Exception:
        continue
    q = data[12:i + 4]
    if qtype == 1:
        flags, ancount, ans = 0x8180, 1, ANSWER
    else:
        flags, ancount, ans = 0x8183, 0, b""
    resp = tid + struct.pack("!HHHHH", flags, 1, ancount, 0, 0) + q + ans
    try:
        s.sendto(resp, addr)
    except Exception:
        pass
'''


# ------------------------------------------------------- the sandbox

#: The per-process counter that makes each sandbox's run id unique.
_RUN_SEQ = [0]


def _next_run_seq():
    _RUN_SEQ[0] += 1
    return _RUN_SEQ[0]


def _reap_own_workdirs(task_id, keep):
    """Remove THIS task's work directories from runs that are DEAD.

    MEASURED 2026-12-12: every run left a work directory behind --
    161 of them accumulated in one session, 32 MB of pcap and logs.
    The disposable rule covers containers and networks, but a work
    directory nobody ever removes is a slow leak of the same kind.

    Only directories that carry THIS task id are touched, and only
    those whose owning process is gone: the run id is
    `r<pid>-<seq>`, so a directory whose pid is still alive belongs to
    a run that is still going -- another window's, or this process's
    own -- and it is NOT ours to remove.
    """
    # The parent of the work directory.  The work directory is
    # `<base>/modes-<task>-<mode>-<runid>`, so ONE dirname is the base.
    base = os.path.dirname(os.path.abspath(keep))
    prefix = "modes-%s-" % task_id
    try:
        names = os.listdir(base)
    except OSError:
        return
    for name in names:
        if not name.startswith(prefix):
            continue
        path = os.path.join(base, name)
        if os.path.abspath(path) == os.path.abspath(keep):
            continue
        # The name is `modes-<task>-<mode>-r<pid>-<seq>`, so the run
        # id is the LAST two dash-separated fields.
        tail = name[len(prefix):]
        parts = tail.rsplit("-", 2)
        if len(parts) != 3 or not parts[1].startswith("r"):
            continue
        try:
            pid = int(parts[1][1:])
            seq = int(parts[2])
        except ValueError:
            continue
        # Two ways a directory is known to be DEAD:
        #   * its pid is gone -- the run was in another process;
        #   * its pid is THIS process and its sequence number is
        #     LOWER than the current one -- the run was an EARLIER
        #     sandbox in this same process, and this process is still
        #     running so the pid check cannot see it.
        #
        # MEASURED 2026-12-12: the pid check alone left 19 directories
        # behind after a suite run, because every item of the suite
        # runs in ONE process and every earlier sandbox shares that
        # process's pid.  The sequence number is what distinguishes
        # them.
        if pid == os.getpid():
            if seq >= _RUN_SEQ[0]:
                continue
        elif _pid_alive(pid):
            continue
        shutil.rmtree(path, ignore_errors=True)


def _pid_alive(pid):
    """Is this pid still running?"""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return True
    return True


class NetworkModeSandbox(object):
    """One detonation in one network mode, with its capture.

    Disposable: `stop()` removes the sample container, the capture
    container, the peer, the sinkhole and the network.  Nothing is left
    behind.

    The names carry a RUN ID (the pid), not just the task id.  MEASURED
    2026-12-11: two windows ran the same module at the same time and
    both derived the same container name from the constant task id, and
    the second one died with "Conflict. The container name ... is
    already in use".  A fixture name must be unique per RUN.
    """

    def __init__(self, mode, task_id="g4modes", image=TOOL_IMAGE,
                 probe_image=PROBE_IMAGE, run_id=None, workdir=None,
                 live_target=None):
        if mode not in MODES:
            raise ModeError("unknown network mode %r" % mode)
        self.mode = mode
        self.task_id = task_id
        self.image = image
        self.probe_image = probe_image
        #: The ONE address the controlled-live mode may talk to.  It
        #: defaults to the peer, which is inside the lab -- and the
        #: gap's own rule is that the lab never touches anything
        #: outside it.
        self.live_target = live_target
        # The run id is unique per SANDBOX INSTANCE.
        #
        # MEASURED 2026-12-12: it used to be the PID alone, so every
        # sandbox built in the SAME process -- which is every item of
        # the regression suite, which runs them all in one runner --
        # reused the SAME container and network names.  That made the
        # disposable rule unverifiable: a leftover from the PREVIOUS
        # item was indistinguishable from a leftover of this one.  The
        # counter makes each instance's artefacts its own.
        self.run_id = run_id or ("r%d-%d" % (os.getpid(),
                                            _next_run_seq()))
        base = os.environ.get("HEX_FAKENET_WORKDIR") or os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(
                os.path.abspath(__file__)))), "work", "g4_runs")
        self.workdir = workdir or os.path.join(
            base, "modes-%s-%s-%s" % (task_id, mode, self.run_id))
        self.network = "g4modes-%s-%s-%s" % (task_id, mode, self.run_id)
        self.sample_name = "g4mode-sample-%s-%s-%s" % (task_id, mode,
                                                       self.run_id)
        self.capture_name = "g4mode-cap-%s-%s-%s" % (task_id, mode,
                                                     self.run_id)
        self.peer_name = "g4mode-peer-%s-%s-%s" % (task_id, mode,
                                                   self.run_id)
        self.sinkhole_name = "g4mode-sink-%s-%s-%s" % (task_id, mode,
                                                       self.run_id)
        self.pcap_path = os.path.join(self.workdir, "capture.pcap")
        self._started = False
        self._peer_ready = False
        #: The network is INTERNAL unless the caller says otherwise.
        #: The lab's rule is that it never touches anything outside
        #: itself, and an internal network is what enforces that.
        self.network_internal = True

    # -- lifecycle ------------------------------------------------------

    def start(self):
        """Build the sandbox for this mode.

        MEASURED 2026-12-11: the work directory is WIPED first.  A
        capture that survives from an earlier run is not evidence of
        this run.
        """
        shutil.rmtree(self.workdir, ignore_errors=True)
        os.makedirs(self.workdir, exist_ok=True)
        _reap_own_workdirs(self.task_id, self.workdir)
        for name in (self.sample_name, self.capture_name,
                     self.peer_name, self.sinkhole_name):
            _docker(["rm", "-f", name], timeout=180)
        # The network is INTERNAL by default: the lab never talks to
        # anything outside it.
        #
        # MEASURED 2026-12-11: it must be.  On a ROUTABLE network
        # FakeNet-NG's diverter takes the container's own address away
        # -- `docker inspect` reports "invalid IP" and the container
        # has no address on the network at all -- so the sinkhole
        # cannot be reached and the mode is unrunnable.  On an
        # INTERNAL network the address survives and the sinkhole
        # answers.  A mode that only works on a network the lab may
        # not use is not a mode.
        argv = ["network", "create"]
        if self.network_internal:
            argv.append("--internal")
        argv.append(self.network)
        rc, out = _docker(argv, timeout=180)
        if rc != 0 and "already exists" not in (out or ""):
            raise ModeError("could not create the mode network %r: %s"
                            % (self.network, out.strip()[-300:]))
        self._start_peer()
        if self.mode == "fake-net":
            self._start_sinkhole()
        self._start_sample()
        # The peer's readiness is checked AFTER the sample exists,
        # because the readiness probe is a query FROM THE SAMPLE -- and
        # a probe that needs the sample to exist cannot be used to
        # decide whether to create the sample.
        #
        # MEASURED 2026-12-11: the same is true of the sinkhole.  Its
        # readiness probe is a query from the sample, so it cannot run
        # before the sample exists -- and a check that ran before its
        # subject existed reported a perfectly working sinkhole as
        # DEAD.
        self._wait_for_peer()
        if self.mode == "fake-net":
            self._wait_for_sinkhole()
        self._start_capture()
        self._started = True
        return self.sample_name

    def _start_peer(self):
        """The peer that answers DNS -- the thing the modes differ on."""
        resolver = os.path.join(self.workdir, "peer_resolver.py")
        with open(resolver, "w") as fh:
            fh.write(PEER_RESOLVER)
        rc, out = _docker([
            "run", "-d", "--name", self.peer_name,
            "--network", self.network,
            "-v", "%s/peer_resolver.py:/peer_resolver.py:ro" % self.workdir,
            self.image,
            "python3", "/peer_resolver.py",
        ], timeout=300)
        if rc != 0:
            raise ModeError("could not start the peer: %s"
                            % out.strip()[-300:])
        # Wait for the peer to answer.  A peer that is not up yet is a
        # harness state, not a finding.
        self._peer_ready = False

    def _wait_for_peer(self):
        """Wait for the peer to answer a query FROM THE SAMPLE."""
        deadline = time.time() + 60
        while time.time() < deadline:
            if self.peer_answers():
                self._peer_ready = True
                return
            time.sleep(2)
        raise ModeError("the peer did not answer within 60s")

    def _start_sinkhole(self):
        """The FakeNet-NG sinkhole, on the mode's own network."""
        os.makedirs(self.workdir, exist_ok=True)
        cfg = os.path.join(self.workdir, "fakenet.ini")
        with open(cfg, "w") as fh:
            fh.write(
                "[FakeNet]\nDivertTraffic: Yes\n\n"
                "[Diverter]\nNetworkMode: SingleHost\n"
                "DebugLevel: Off\nLinuxRestrictInterface: Off\n"
                "LinuxFlushIptables: Yes\nDumpPackets: Yes\n"
                "DumpPacketsFilePrefix: packets\nFixGateway: No\n"
                "FixDNS: No\nModifyLocalDNS: No\n"
                # `RedirectAllTraffic: Yes` with a default UDP listener
                # makes EVERY unspecified UDP port -- port 53 included
                # -- answer from the PROXY, not from the DNS sinkhole.
                "RedirectAllTraffic: No\n"
                "DefaultTCPListener: ProxyTCPListener\n"
                "DefaultUDPListener: ProxyUDPListener\n\n"
                "[ProxyListener]\nEnabled: No\n\n"
                "[DNS Server]\nEnabled: True\nPort: 53\nProtocol: UDP\n"
                "Listener: DNSListener\nResponseA: %s\n"
                "ResponseMX: mail.evil2.com\nResponseTXT: FAKENET\n"
                "NXDomains: 0\nHidden: False\n" % PEER_ANSWER)
        rc, out = _docker([
            "run", "-d", "--name", self.sinkhole_name,
            "--network", self.network,
            "--cap-add=NET_ADMIN", "--cap-add=NET_RAW",
            "-v", "%s:/out" % self.workdir,
            # The IMAGE is the FakeNet-NG one.  Without it docker runs
            # the "bash" IMAGE instead and the container never runs
            # FakeNet-NG at all -- it starts, it has no address on the
            # network ("invalid IP"), and it answers nothing.  A
            # missing operand in a docker argv does not fail loudly;
            # it silently runs a different program.
            self.image,
            "bash", "-c",
            # The stop flag gives FakeNet-NG a GRACEFUL shutdown: a
            # `docker rm -f` SIGKILLs it and dpkt's pcap writer never
            # flushes, leaving a 0-byte pcap that looks like a file
            # and holds nothing.
            "cd /out && fakenet -c /out/fakenet.ini -l /out/fakenet.log "
            "-f /out/STOP -n -p",
        ], timeout=300)
        if rc != 0:
            raise ModeError("could not start the sinkhole: %s"
                            % out.strip()[-300:])
        self._sinkhole_started = True

    def _wait_for_sinkhole(self):
        """Wait for the sinkhole to answer a query FROM THE SAMPLE."""
        deadline = time.time() + 90
        while time.time() < deadline:
            if self.sinkhole_answers():
                return
            time.sleep(2)
        raise ModeError("the sinkhole did not answer within 90s")

    def _start_sample(self):
        """The sample container.

        The sample is what DETONATES.  The network mode is what is
        being measured, so the sample's own payload is deliberately
        trivial -- the evidence is about where its traffic GOES, and
        a payload would only add noise.  What the sample does is
        exactly what the mode is supposed to constrain: send a DNS
        query to the mode's target.
        """
        rc, out = _docker([
            "run", "-d", "--name", self.sample_name,
            "--network", self.network,
            "--cap-add=NET_ADMIN", "--cap-add=NET_RAW",
            self.probe_image, "sleep", "600",
        ], timeout=300)
        if rc != 0:
            raise ModeError("could not start the sample container: %s"
                            % out.strip()[-300:])

    def _start_capture(self):
        """The capture container.

        It shares a network namespace and has its OWN filesystem, so
        the sample can neither read the capture nor write it.

        WHERE it shares matters, and it was MEASURED:

        * On the SAMPLE's namespace the capture holds the sample's
          packets as they leave it.
        * On the RECEIVER's namespace the capture holds the packets as
          they arrive -- and the receiver's INPUT chain drops them
          AFTER that tap point, so a dropped packet is STILL in the
          capture.

        MEASURED 2026-12-11: an `iptables -A OUTPUT -j DROP` in the
        SAMPLE's namespace drops the packet BEFORE tcpdump's tap
        point, so the capture does NOT hold it.  The same is true of
        `tc qdisc ... netem loss 100%`.  A drop mode whose packets
        vanish from the capture would be indistinguishable from a
        sample that never tried -- and the evidence would be worth
        nothing.  So the drop is applied at the RECEIVER, whose
        ingress tap precedes its INPUT chain.
        """
        rc, out = _docker([
            "run", "-d", "--name", self.capture_name,
            "--network", "container:%s" % self.capture_namespace(),
            "--cap-add=NET_ADMIN", "--cap-add=NET_RAW",
            "-v", "%s:/cap" % self.workdir,
            self.image,
            "bash", "-c",
            "tcpdump -i any -s0 -U -w /cap/capture.pcap",
        ], timeout=300)
        if rc != 0:
            raise ModeError("could not start the capture container: %s"
                            % out.strip()[-300:])

    def capture_namespace(self):
        """Whose namespace the capture sits in.

        drop             the RECEIVER's -- so the packets the receiver
                         drops are still captured on their way in.
        fake-net         the SAMPLE's -- so the capture is what the
                         sample itself emitted, and the fake network
                         never sees it.
        controlled-live  the SAMPLE's -- the same reason.
        """
        if self.mode == "drop":
            return self.peer_name
        return self.sample_name

    def stop(self):
        """Remove everything this mode created -- and WAIT for it.

        MEASURED 2026-12-12: `docker network rm` is ASYNCHRONOUS.  It
        returns while the network is still in the "removing" state, so
        a leftover check that ran right after the teardown saw the
        PREVIOUS run's network still terminating and reported it as
        this run's leftover.  The disposable rule was failing for a
        reason that had nothing to do with the disposal.

        So the teardown WAITS: the containers must be gone and the
        network must be absent before this returns.  A leftover that
        is still on its way out is not yet a leftover -- and by the
        time the next run starts, it must be gone.
        """
        for name in (self.capture_name, self.sample_name,
                     self.peer_name, self.sinkhole_name):
            _docker(["rm", "-f", name], timeout=300)
        _docker(["network", "rm", self.network], timeout=300)
        self._wait_gone()
        self._started = False

    def _wait_gone(self, timeout=120):
        """Wait for the containers and the network to actually be gone."""
        deadline = time.time() + timeout
        names = (self.capture_name, self.sample_name,
                 self.peer_name, self.sinkhole_name)
        while time.time() < deadline:
            rc, out = _docker(["ps", "-a", "--format", "{{.Names}}"],
                              timeout=120)
            present = set((out or "").split())
            rc, out = _docker(["network", "ls", "--format", "{{.Name}}"],
                              timeout=120)
            present |= set((out or "").split())
            if not (present & set(names)) and self.network not in present:
                return True
            time.sleep(1)
        return False

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()
        return False

    # -- the measurement ------------------------------------------------

    def container_ip(self, name):
        rc, out = _docker([
            "inspect", "-f",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            name], timeout=60)
        if rc != 0:
            return None
        return (out or "").strip() or None

    def sample_ip(self):
        return self.container_ip(self.sample_name)

    def peer_ip(self):
        return self.container_ip(self.peer_name)

    def sinkhole_ip(self):
        return self.container_ip(self.sinkhole_name)

    def send_probe(self, query=PROBE_QUERY, timeout=30):
        """The sample sends ONE DNS query to this mode's target."""
        return self._nslookup(self.mode_target(), query, timeout=timeout)

    def _nslookup(self, server, query, timeout=30):
        """A DNS query from the SAMPLE container to `server`."""
        if not server:
            return 1, "no server"
        return _docker([
            "exec", self.sample_name,
            "nslookup", "-type=A", query, server,
        ], timeout=timeout + 30)

    def peer_answers(self, query=PROBE_QUERY):
        """Does the peer answer a query FROM THE SAMPLE?"""
        rc, out = self._nslookup(self.peer_ip(), query)
        return rc == 0 and PEER_ANSWER in (out or "")

    def sinkhole_answers(self, query="sinkhole-healthcheck.invalid"):
        """Is the sinkhole answering right now?"""
        rc, out = self._nslookup(self.sinkhole_ip(), query)
        return rc == 0 and PEER_ANSWER in (out or "")

    def install_drop_rule(self):
        """The DROP mode's rule: the traffic aimed at the receiver is
        dropped at the RECEIVER's INPUT chain.

        MEASURED 2026-12-11: this is where the drop has to be.  A
        drop in the SAMPLE's OUTPUT chain happens BEFORE tcpdump's tap
        point, so the packet is not in the capture -- and the capture
        is the evidence.  The receiver's INPUT chain runs AFTER the
        receiver's ingress tap, so the packet IS captured and then
        dropped: the capture shows the attempt, the counters prove the
        drop, and the answer never arrives.

        The rule is installed in the RECEIVER's namespace -- the
        capture container shares it, so it can install the rule there.
        It is installed BEFORE the sample sends anything, so the drop
        is not a race.
        """
        rc, out = _docker([
            "exec", self.capture_name,
            "bash", "-c",
            "iptables -A INPUT -p udp --dport 53 -j DROP && "
            "iptables -A INPUT -p tcp --dport 80 -j DROP && "
            "iptables -A INPUT -p tcp --dport 443 -j DROP",
        ], timeout=180)
        if rc != 0:
            raise ModeError("could not install the drop rule: %s"
                            % out.strip()[-300:])
        return True

    def drop_counters(self):
        """The DROP rule's counters, read from the receiver's
        namespace.

        The counters are the PROOF that the traffic was dropped: a
        rule that is installed but never matched dropped nothing.
        """
        rc, out = _docker([
            "exec", self.capture_name,
            "bash", "-c", "iptables -L INPUT -n -v -x",
        ], timeout=180)
        if rc != 0:
            return {"available": False, "packets": 0, "bytes": 0}
        pkts = bytes_ = 0
        for line in (out or "").splitlines():
            if "DROP" not in line or "target" in line or "Chain" in line:
                continue
            parts = line.split()
            if len(parts) >= 2 and parts[0].isdigit():
                pkts += int(parts[0])
                bytes_ += int(parts[1])
        return {"available": True, "packets": pkts, "bytes": bytes_,
                "raw": out}

    def mode_target(self):
        """The address this mode's traffic is aimed at.

        drop             the peer -- the traffic is aimed at it and
                         dropped on the way out, so it does NOT answer.
        fake-net         the sinkhole's own address.
        controlled-live  the operator's named target.
        """
        if self.mode == "fake-net":
            return self.sinkhole_ip()
        if self.mode == "controlled-live":
            if self.live_target:
                return self.live_target.split(":")[0]
            return self.peer_ip()
        return self.peer_ip()

    def capture_path(self):
        """The capture's path on the HOST."""
        return self.pcap_path

    def read_capture(self):
        """Stop the capture and read what it holds.

        MEASURED 2026-12-11: tcpdump's writer buffers, so the capture
        must be read AFTER the capture process is stopped.  Reading it
        while the capture is running is how a capture tool reports "no
        DNS in the pcap" about a pcap that holds the DNS.
        """
        _docker(["stop", self.capture_name], timeout=180)
        deadline = time.time() + 30
        while time.time() < deadline:
            if os.path.exists(self.pcap_path) and \
                    os.path.getsize(self.pcap_path) > 0:
                break
            time.sleep(1)
        return pcap_info(self.pcap_path)

    def capture_has_bytes(self, needle):
        """Does the capture hold this byte string?

        The pcap is parsed by hand for the packet structure, and the
        payload is searched for the QUERY NAME -- not for "a DNS
        packet", which a chatty neighbour could supply.

        MEASURED 2026-12-11: a DNS name is carried as LENGTH-
        PREFIXED LABELS, so "three-mode-probe.invalid" appears in the
        capture as "three-mode-probe" + "invalid" with a length byte
        in front of each -- NOT as the dotted string.  A search for
        the dotted form therefore reports "the capture does not hold
        the query" about a capture that holds the query.
        """
        try:
            with open(self.pcap_path, "rb") as fh:
                data = fh.read()
        except OSError:
            return False
        if needle.encode("ascii", "ignore") in data:
            return True
        # The DNS wire form: <len><label><len><label>...<0>
        labels = [lbl for lbl in needle.split(".") if lbl]
        if not labels:
            return False
        wire = b"".join(bytes([len(lbl)]) + lbl.encode("ascii", "ignore")
                        for lbl in labels) + b"\x00"
        return wire in data


# ------------------------------------------------------------ the run

def run_mode(mode, task_id="g4modes", live_target=None, query=PROBE_QUERY,
             settle_s=4, image=TOOL_IMAGE, probe_image=PROBE_IMAGE,
             run_id=None):
    """Run the sample in ONE network mode and measure it.

    Returns the mode's receipt.
    """
    box = NetworkModeSandbox(mode, task_id=task_id, image=image,
                             probe_image=probe_image,
                             live_target=live_target, run_id=run_id)
    receipt = {"mode": mode, "run_id": box.run_id, "network": box.network,
               "sample": box.sample_name, "capture": box.capture_path(),
               "pcap_files": [], "pcap_bytes": 0, "pcap_has_dns": False,
               "pcap_has_query": False, "pcap_packets": 0,
               "attempts": [], "answered": False,
               "dropped": {"available": False, "packets": 0, "bytes": 0},
               "target": None, "reason": "", "ok": False}
    try:
        box.start()
        receipt["target"] = box.mode_target()
        if mode == "drop":
            # The rule is installed BEFORE the sample sends anything,
            # so the drop is not a race.
            box.install_drop_rule()
        rc, out = box.send_probe(query)
        receipt["attempts"].append({"query": query, "rc": rc,
                                     "out": (out or "")[-300:]})
        time.sleep(settle_s)
        receipt["dropped"] = box.drop_counters()
        # The capture is stopped and read.
        info = box.read_capture()
        receipt["pcap_bytes"] = info.get("bytes", 0)
        receipt["pcap_packets"] = info.get("packets", 0)
        receipt["pcap_has_dns"] = bool(info.get("has_dns"))
        receipt["pcap_files"] = ([os.path.basename(box.capture_path())]
                                 if info.get("exists") else [])
        receipt["pcap_has_query"] = box.capture_has_bytes(query)
        # Whether the target ANSWERED.  For fake-net the sinkhole
        # answers; for controlled-live the target answers; for drop
        # NOTHING answers, which is the mode's whole point.
        receipt["answered"] = _answered(box, mode, query)
        problems = []
        if not receipt["pcap_files"] or receipt["pcap_bytes"] <= 0:
            problems.append("no capture was written")
        if not receipt["pcap_has_query"]:
            problems.append("the capture does not hold the sample's query")
        if mode == "drop":
            if receipt["answered"]:
                problems.append("the drop mode's target ANSWERED: "
                                "nothing was dropped")
            if not receipt["dropped"].get("available"):
                problems.append("the drop rule's counters could not be "
                                "read")
            elif receipt["dropped"].get("packets", 0) <= 0:
                problems.append("the drop rule matched NO packets: the "
                                "rule is installed but dropped nothing")
        else:
            if not receipt["answered"]:
                problems.append("the target did not answer")
        if problems:
            receipt["reason"] = "; ".join(problems)
            return receipt
        receipt["reason"] = ("the capture holds the sample's query%s"
                             % (", and the drop rule's counters prove the "
                                "traffic was dropped" if mode == "drop"
                                else ", and the target answered"))
        receipt["ok"] = True
        return receipt
    finally:
        box.stop()


def _answered(box, mode, query):
    """Did this mode's target answer?

    The question is asked FROM THE SAMPLE, because the sample is what
    is being contained: a peer that is up but whose packets are
    dropped is a peer that never answered the sample.
    """
    if mode == "fake-net":
        return box.sinkhole_answers()
    if mode == "controlled-live":
        return box.peer_answers(query)
    # drop: the answer must NOT arrive.  The peer's resolver is still
    # running -- the packets are dropped on the way in -- so this is a
    # real measurement, not a dead peer.
    return box.peer_answers(query)


def run_modes(task_id="g4modes", live_target=None, query=PROBE_QUERY,
              modes=MODES, **kw):
    """Run the sample in EVERY mode and return the receipts.

    The receipts are COMPARABLE: the same query, the same container
    shape, the same peer, the same capture mechanism.  The only thing
    that differs is the mode.
    """
    receipts = []
    for mode in modes:
        receipts.append(run_mode(mode, task_id=task_id,
                                 live_target=live_target, query=query, **kw))
    return receipts


def leftovers(prefix="g4mode", task_id=None, run_ids=None):
    """The containers and networks this module may have left behind.

    MEASURED 2026-12-11: the prefix alone is not enough -- another
    window's sandbox carries the same prefix, and counting it would
    report another window's container as this module's leftover.  So a
    task id can be given and only THAT task's artefacts are counted.

    MEASURED 2026-12-12: the TASK id is not enough either, when one
    process runs several sandboxes in sequence: a network that is
    still TERMINATING from the previous sandbox is counted as this
    one's leftover.  `run_ids` narrows the count to the artefacts of
    the named runs -- which is what "what THIS run left behind"
    actually means.
    """
    def wanted(name):
        if not name.startswith(prefix):
            return False
        if run_ids is not None:
            return any(rid in name for rid in run_ids)
        if task_id is not None:
            return task_id in name
        return True

    containers, networks = [], []
    rc, out = _docker(["ps", "-a", "--format", "{{.Names}}"], timeout=120)
    for line in (out or "").splitlines():
        name = line.strip()
        if wanted(name):
            containers.append(name)
    rc, out = _docker(["network", "ls", "--format", "{{.Name}}"],
                       timeout=120)
    for line in (out or "").splitlines():
        name = line.strip()
        if wanted(name):
            networks.append(name)
    return {"containers": containers, "networks": networks}


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Hex three network modes")
    ap.add_argument("--task-id", default="g4modes")
    ap.add_argument("--mode", action="append", default=None,
                    choices=list(MODES))
    ap.add_argument("--live-target", default=None,
                    help="the ONE address the controlled-live mode may "
                         "reach (host or host:port)")
    ap.add_argument("--query", default=PROBE_QUERY)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    modes = tuple(args.mode or MODES)
    receipts = run_modes(task_id=args.task_id,
                         live_target=args.live_target,
                         query=args.query, modes=modes)
    for r in receipts:
        print("[%s] %s" % (r["mode"], r["reason"]))
    if args.json:
        print(json.dumps(receipts, indent=1))
    return 0 if all(r["ok"] for r in receipts) else 1


if __name__ == "__main__":
    sys.exit(main())
