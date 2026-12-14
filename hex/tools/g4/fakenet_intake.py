#!/usr/bin/env python3
"""Hex -- the FakeNet-NG INTAKE: a DNS sinkhole and a PCAP, always on.

THE GAP
-------
`G4-fakenet-ng-dns-sinkhole-pcap` --

    "FakeNet-NG intake: DNS sinkhole + PCAP always on; every sample
     DNS query lands in the log"

WHY IT IS A CONTAINER AND NOT A PACKAGE
---------------------------------------
MEASURED 2026-12-11: FakeNet-NG is NOT installable on this host as a
user-level package.  On Linux it diverts traffic with **NFQUEUE**, so
it needs `CAP_NET_ADMIN`, `iptables`, and `libnetfilter-queue`; the
port-53 listener additionally needs port 53 free, which is a
systemd-resolved socket on any modern Ubuntu.  A container with
`--privileged --cap-add=NET_ADMIN --cap-add=NET_RAW` gets all of that
without touching the host's resolver -- which matters, because
"free port 53" on the HOST means stopping systemd-resolved, and that
is not something a capture tool should do to the machine it runs on.

So the intake is a container (`hexg4-fakenet:3.5`, built from the
upstream source, FakeNet-NG 3.5), and the SAMPLE runs in a SECOND
container on the same network.  That second container is what makes
the measurement meaningful: the sample's DNS query has to cross the
network and land in the sinkhole's log.

THE TWO ARTEFACTS THE GAP ASKS FOR
----------------------------------
1. **The DNS sinkhole.** FakeNet-NG's DNSListener answers every query
   and logs `Received <TYPE> request for domain '<qname>'`.
2. **The PCAP.** `DumpPackets: Yes` makes the diverter write every
   packet it sees, as it sees it, to a `.pcap`.

THE RULE THAT MAKES THIS A VERDICT
-----------------------------------
**A sinkhole that is off, and a query that escapes unlogged, must be
distinguishable from a sinkhole that is on.**  So the receipt is not
"the tool exited 0" -- it is a LIST of the queries that were actually
observed in the sinkhole's own log, cross-checked against the PCAP
that was actually written, with the sinkhole's OWN liveness checked
before and after the run.

This is the same discipline as
`tools/g4/vuln_flow.py`: a zero from a dead target is not a verdict.
If the sinkhole was not answering, the list of observed queries is
EMPTY, and an empty list against a sinkhole that never ran is not a
pass -- it is a FAILURE.  `intake_probe()` therefore reports
`sinkhole_live`, and the receipt carries it.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time

DOCKER = "docker"

#: The image, built from the upstream FakeNet-NG source (3.5).
FAKENET_IMAGE = "hexg4-fakenet:3.5"

#: The upstream release this image was built from.  Recorded so the
#: evidence says WHICH FakeNet-NG produced the log.
FAKENET_VERSION = "3.5"

#: The image digest, MEASURED 2026-12-11 on this host.  It says WHICH
#: bits were captured with.
#:   hexg4-fakenet@sha256:fda3911415aafd3c6438bb63288e6e8c913dd45e57c17bcb59d5f07efb67b899
FAKENET_IMAGE_DIGEST = ("sha256:fda3911415aafd3c6438bb63288e6e8c913dd45e"
                        "57c17bcb59d5f07efb67b899")

#: FakeNet-NG's own DNS log line.  MEASURED 2026-12-11 from
#: fakenet/listeners/DNSListener.py:
#:     'Received %s request for domain \'%s\'.'
#: and, when the process is identified:
#:     'Received %s request for domain \'%s\' from %s (%s)'
_DNS_LOG_RE = re.compile(
    r"Received\s+(?P<qtype>[A-Z0-9]+)\s+request\s+for\s+domain\s+"
    r"'(?P<qname>[^']+)'"
)

#: The config the intake runs with.  Only two things are changed from
#: the upstream default:
#:   * `DumpPackets: Yes` -- the PCAP, always on (the gap says so).
#:   * `NetworkMode: SingleHost` -- this container IS the host of the
#:     sample's traffic, because the sample is in a PEER container on
#:     the same network and FakeNet-NG's SingleHost mode captures the
#:     container's own traffic (the sample's traffic arrives at it as
#:     forwarded packets).
#: `LinuxFlushIptables` stays Yes: this container's iptables are its
#: own, and there is no second FakeNet-NG to protect.
_CONFIG_TEMPLATE = """[FakeNet]
DivertTraffic: Yes

[Diverter]
NetworkMode: SingleHost
DebugLevel: Off
LinuxRestrictInterface: Off
LinuxFlushIptables: Yes
DumpPackets: Yes
DumpPacketsFilePrefix: packets
FixGateway: No
FixDNS: No
ModifyLocalDNS: No
# MEASURED 2026-12-11: `RedirectAllTraffic: Yes` with a default UDP
# listener makes EVERY unspecified UDP port -- port 53 included --
# answer from the PROXY listener, not from the DNS sinkhole.  So with
# the sinkhole switched OFF the port still answers, the queries are
# still logged (by the proxy, not the sinkhole), and the intake's
# claims are indistinguishable from the truth.  The traffic must go
# to the DNS sinkhole and NOWHERE ELSE, or "the sinkhole is on" is not
# a thing the platform can measure.
RedirectAllTraffic: No
DefaultTCPListener: ProxyTCPListener
DefaultUDPListener: ProxyUDPListener

[ProxyListener]
Enabled: No
"""

#: The DNS listener has to be ON -- that is the sinkhole.
#:
#: MEASURED 2026-12-11: three things are MANDATORY for a listener, and
#: each one's absence fails SILENTLY or with a misleading error:
#:
#:   * `Protocol` -- without it FakeNet-NG exits with
#:       ERROR: Protocol not defined for listener HTTPListener
#:   * `Listener: <Module>` -- WITHOUT IT THE LISTENER IS NEVER
#:     STARTED AT ALL.  fakenet.py reads `listener_config['listener']`
#:     and, when the key is absent, logs "Anonymous <name> listener"
#:     at DEBUG level and CONTINUES -- so the config parses, the
#:     diverter starts, the PCAP is written, and there is NO sinkhole.
#:     The log shows nothing about it at INFO level.  That is the
#:     worst shape of failure: the capture looks like it is working.
#:   * the section NAME is what the log line says -- the upstream
#:     default calls the DNS sinkhole section `[DNS Server]`, not
#:     `[DNSListener]`, and the section name is what appears in the
#:     log line "Received A request for domain '...'".
_DNS_LISTENER = """[DNS Server]
Enabled: True
Port: 53
Protocol: UDP
Listener: DNSListener
ResponseA: 192.0.2.123
ResponseMX: mail.evil2.com
ResponseTXT: FAKENET
NXDomains: 0
Hidden: False
"""

_HTTP_LISTENER = """[HTTPListener80]
Enabled: True
Port: 80
Protocol: TCP
Listener: HTTPListener
UseSSL: No
Webroot: defaultFiles/
Timeout: 10
DumpHTTPPosts: Yes
DumpHTTPPostsFilePrefix: http
Hidden: False
"""

#: The sample container's image.  It only needs a resolver and a way
#: to send a DNS query; `busybox` has both (`nslookup`).
PROBE_IMAGE = "busybox:1.36.1"


class IntakeError(Exception):
    """Something about the intake failed.  The message is the reason."""


# --------------------------------------------------------------- helpers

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


# ----------------------------------------------------------- the intake

class FakeNetIntake:
    """A FakeNet-NG intake: the DNS sinkhole and the PCAP, in a
    container, with a SAMPLE container that sends queries at it.

    Disposable: `stop()` removes the sample container, the intake
    container and the network.  Nothing is left behind.
    """

    def __init__(self, task_id="g4fakenet", image=FAKENET_IMAGE,
                 probe_image=PROBE_IMAGE, network=None, run_id=None):
        self.task_id = task_id
        self.image = image
        self.probe_image = probe_image
        # MEASURED 2026-12-11: the container and network names must be
        # UNIQUE PER RUN, not per task.  Two windows ran the suite at
        # the same time, both used the intake name
        # `g4fn-intake-g4fnintake`, and the second one died with
        #     Conflict. The container name "/g4fn-intake-g4fnintake" is
        #     already in use by container "91e2aa36..."
        # The rule is the same one the DVWA peer learned: a fixture
        # that two processes share by NAME is two fixtures fighting
        # over one name.  The run id makes each process's intake its
        # own -- and the teardown removes exactly what it created.
        self.run_id = run_id or ("r%d" % os.getpid())
        self.network = network or ("g4fakenet-%s-%s" % (task_id,
                                                        self.run_id))
        self.intake_name = "g4fn-intake-%s-%s" % (task_id, self.run_id)
        self.probe_name = "g4fn-probe-%s-%s" % (task_id, self.run_id)
        # The work directory holds the config, the log and the pcap.
        #
        # MEASURED 2026-12-11: it used to be derived from this file's
        # own location -- and that breaks the TEETH, because a mutated
        # COPY of the module lives in a scratch directory, so the
        # relative path resolves into the scratch dir's parent and the
        # mutation dies with `PermissionError` before it can run.  A
        # tooth that fires for the wrong reason is worse than no tooth,
        # so the location is overridable and the teeth set it.
        base = os.environ.get("HEX_FAKENET_WORKDIR") or os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(
                os.path.abspath(__file__)))), "work", "g4_runs")
        self.workdir = os.path.join(base, "fakenet-%s-%s" % (task_id,
                                                              self.run_id))
        self.log_path = os.path.join(self.workdir, "fakenet.log")
        self.pcap_dir = os.path.join(self.workdir, "pcap")
        self.stop_flag = os.path.join(self.workdir, "STOP")
        self._started = False

    # -- lifecycle ------------------------------------------------------

    def start(self):
        """Start the intake container and wait for the sinkhole.

        Returns the container name.

        MEASURED 2026-12-11: the work directory is WIPED first.  The
        log and the pcap are APPEND-only artefacts of the container's
        own run, and a directory that survives a previous run carries
        that run's log and pcap forward.  That is not a tidiness
        issue, it is a CORRECTNESS one: the "the query landed in the
        log" check would be satisfied by a log written by an EARLIER
        run, and the "the pcap holds DNS" check would be satisfied by
        a pcap written by an EARLIER run -- which is exactly why the
        teeth could not fire.  A stale artefact is not evidence.
        """
        shutil.rmtree(self.workdir, ignore_errors=True)
        os.makedirs(self.workdir, exist_ok=True)
        os.makedirs(self.pcap_dir, exist_ok=True)
        self._write_config()
        # The network: an INTERNAL one, so the containers can reach
        # each other and NOTHING else.  The sample must not be able to
        # reach the outside world -- a capture tool that can be
        # exfiltrated through is not a sinkhole.
        self._ensure_network()
        # A leftover with THIS name would be a leftover from a run that
        # was killed.  It is ours (the name carries this run's id), so
        # it is removed before the start -- but ONLY this name, never a
        # wildcard, because another process's intake is not ours.
        _docker(["rm", "-f", self.intake_name], timeout=120)
        _docker(["rm", "-f", self.probe_name], timeout=120)
        rc, out = _docker([
            "run", "-d", "--name", self.intake_name,
            "--network", self.network,
            "--cap-add=NET_ADMIN", "--cap-add=NET_RAW",
            "-v", "%s:/out" % self.workdir,
            "-w", "/out/pcap",
            self.image,
            "bash", "-c",
            # FakeNet-NG logs to a file; --no-console-output keeps the
            # container's stdout clean, and --no-pause keeps it from
            # waiting for a keypress at shutdown.
            #
            # MEASURED 2026-12-11: the pcap is written to the process's
            # CURRENT WORKING DIRECTORY, named
            # `<DumpPacketsFilePrefix>_<timestamp>.pcap`.  It is NOT
            # written next to the config, so the container's working
            # directory has to BE the pcap directory.
            #
            # The stop flag gives FakeNet-NG a GRACEFUL shutdown.  A
            # `docker rm -f` SIGKILLs it, and dpkt's pcap writer never
            # flushes -- so the file is left at 0 bytes.  That is a
            # 0-byte pcap, which is not a capture: it looks like a
            # file and holds nothing.
            "fakenet -c /out/fakenet.ini -l /out/fakenet.log "
            "-f /out/STOP -n -p"
        ], timeout=300)
        if rc != 0:
            raise IntakeError("could not start the FakeNet-NG intake: %s"
                              % out.strip()[-400:])
        self._started = True
        return self.intake_name

    def _write_config(self):
        cfg = os.path.join(self.workdir, "fakenet.ini")
        with open(cfg, "w") as fh:
            fh.write(_CONFIG_TEMPLATE)
            fh.write(_DNS_LISTENER)
            fh.write(_HTTP_LISTENER)
        return cfg

    def _ensure_network(self):
        rc, out = _docker(["network", "create", "--internal",
                            self.network], timeout=120)
        if rc != 0 and "already exists" not in (out or ""):
            raise IntakeError("could not create the intake network %r: %s"
                              % (self.network, out.strip()[-300:]))

    def stop(self, graceful=True):
        """Remove the sample, the intake and the network.

        The intake is stopped GRACEFULLY first, through its stop flag:
        FakeNet-NG's `finally` block closes the diverter, which closes
        the pcap writer, which flushes the captured packets to disk.  A
        `docker rm -f` SIGKILLs the process and the pcap stays at
        0 bytes -- a file that looks like a capture and holds nothing.
        """
        if graceful and self._started:
            try:
                with open(self.stop_flag, "w") as fh:
                    fh.write("stop\n")
            except OSError:
                pass
            # Wait for FakeNet-NG to notice the flag and shut down.
            deadline = time.time() + 60
            while time.time() < deadline:
                rc, out = _docker(["ps", "-a", "--format", "{{.Names}}"],
                                  timeout=60)
                if self.intake_name not in (out or ""):
                    break
                time.sleep(1)
        for name in (self.probe_name, self.intake_name):
            _docker(["rm", "-f", name], timeout=300)
        _docker(["network", "rm", self.network], timeout=300)
        try:
            os.remove(self.stop_flag)
        except OSError:
            pass
        self._started = False

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()
        return False

    # -- the measurement ------------------------------------------------

    def sinkhole_live(self, timeout=20):
        """Is the sinkhole ANSWERING right now?

        The check is the sinkhole's OWN behaviour: a DNS query sent to
        its address must come back with an answer.  A container that is
        up but whose listener is dead answers nothing -- and "the
        container is up" is not the property the gap asks for.

        MEASURED 2026-12-11: the answer FakeNet-NG gives is the
        configured `ResponseA` (192.0.2.123), NOT an NXDOMAIN.  A
        liveness check that looked for NXDOMAIN therefore reported a
        perfectly working sinkhole as DEAD -- the check was wrong, not
        the sinkhole.  The check now looks for the sinkhole's own
        answer.
        """
        ip = self.intake_ip()
        if not ip:
            return False
        marker = "sinkhole-healthcheck.invalid"
        rc, out = _docker([
            "run", "--rm", "--network", self.network, self.probe_image,
            "nslookup", "-type=A", marker, ip,
        ], timeout=timeout + 60)
        text = out or ""
        answered = "192.0.2.123" in text
        if not answered:
            return False
        # The sinkhole answered.  Whether it ALSO LOGGED the query is a
        # SEPARATE property, and it is checked separately -- see
        # `observed_queries` and the `missing` list in the receipt.
        #
        # MEASURED 2026-12-11: the liveness check used to depend on the
        # log being readable, so a defect in the log parse made the
        # sinkhole look DEAD.  Then the tooth that breaks the log parse
        # fired for the wrong reason -- the check complained "the
        # sinkhole was dead" instead of "the query escaped unlogged" --
        # and the two properties could not be told apart.  LIVENESS
        # MEANS ANSWERING; LOGGING IS ITS OWN CLAIM.
        return True

    def intake_ip(self):
        rc, out = _docker([
            "inspect", "-f",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            self.intake_name], timeout=60)
        if rc != 0:
            return None
        return (out or "").strip() or None

    def query(self, name, qtype="A", timeout=60):
        """Send ONE DNS query from the probe container to the sinkhole.

        Returns (rc, output).  The query is sent from a SECOND
        container on the same network -- the sinkhole's own log must
        record a query that CROSSED the network, not one the sinkhole
        container made to itself.
        """
        ip = self.intake_ip()
        if not ip:
            return 1, "the intake has no address on %r" % self.network
        return _docker([
            "run", "--rm", "--network", self.network, self.probe_image,
            "nslookup", "-type=%s" % qtype, name, ip,
        ], timeout=timeout)

    def log_text(self):
        """The sinkhole's own log file."""
        try:
            with open(self.log_path, "r", errors="replace") as fh:
                return fh.read()
        except OSError:
            return ""

    def observed_queries(self, log=None):
        """The queries the sinkhole's OWN log records.

        Returns a list of {"qname", "qtype"} dicts, in the order the
        log records them.  This is the LIST the gap asks for: every
        sample DNS query must land in it.
        """
        text = self.log_text() if log is None else log
        out = []
        for m in _DNS_LOG_RE.finditer(text):
            out.append({"qname": m.group("qname"),
                        "qtype": m.group("qtype")})
        return out

    def pcaps(self):
        """The pcap files FakeNet-NG wrote."""
        try:
            names = sorted(os.listdir(self.pcap_dir))
        except OSError:
            return []
        return [os.path.join(self.pcap_dir, n) for n in names
                if n.endswith(".pcap")]

    def pcap_has_dns(self, path):
        """Does the pcap contain a DNS packet?

        MEASURED 2026-12-11: FakeNet-NG writes the pcap with
        `linktype=dpkt.pcap.DLT_RAW`, which on LINUX is the number
        **12**, so the file holds RAW IP packets, not Ethernet frames.
        A DNS query is a UDP packet to port 53, so the check reads the
        IPv4 header's protocol field (17 = UDP) and the UDP header's
        destination port.

        The check is deliberately a byte-level read and not a
        `tshark -r` invocation: the file must be readable by the
        platform's OWN parser, and a check that shells out to a tool
        that may be absent would be a check that cannot be trusted.
        """
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            return False
        return _raw_pcap_has_dns(data)


def _raw_pcap_has_dns(data):
    """Is there a DNS (UDP/53) packet in this raw-IP pcap?

    A pcap's global header is 24 bytes; each record header is 16
    bytes (ts_sec, ts_usec, incl_len, orig_len) and is followed by
    `incl_len` bytes of packet.  FakeNet-NG writes DLT_RAW, so each
    packet starts with the IPv4 header.
    """
    if len(data) < 24:
        return False
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "little"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = "big"
    else:
        return False
    linktype = int.from_bytes(data[20:24], endian)
    # MEASURED 2026-12-11: dpkt's `dpkt.pcap.DLT_RAW` is 12 on LINUX
    # (it is 101 on the BSDs).  A parser that only accepts 101 reads
    # FakeNet-NG's pcap as an empty file -- the capture is there and
    # the check says there is nothing.  Both are accepted, because
    # both mean "raw IP packets".
    if linktype not in (12, 101):          # DLT_RAW
        return False
    off = 24
    while off + 16 <= len(data):
        incl = int.from_bytes(data[off + 8:off + 12], endian)
        off += 16
        pkt = data[off:off + incl]
        off += incl
        if len(pkt) < 20:
            continue
        if (pkt[0] >> 4) != 4:            # not IPv4
            continue
        ihl = (pkt[0] & 0x0F) * 4
        if len(pkt) < ihl + 8:
            continue
        proto = pkt[9]
        if proto != 17:                    # not UDP
            continue
        dport = int.from_bytes(pkt[ihl + 2:ihl + 4], "big")
        if dport == 53:
            return True
    return False


def intake_probe(task_id="g4fakenet", queries=("sinkhole-probe.invalid",),
                 settle_s=3, image=FAKENET_IMAGE,
                 probe_image=PROBE_IMAGE):
    """The whole intake, measured.

    Returns a receipt:
        {"sinkhole_live_before", "sinkhole_live_after", "queries",
         "observed", "missing", "pcap_files", "pcap_has_dns",
         "reason", "ok"}

    `ok` is True only when:
      * the sinkhole answered BEFORE the queries (it was on);
      * every query the sample sent appears in the sinkhole's own log;
      * a pcap file exists and contains a DNS packet;
      * the sinkhole still answered AFTER the queries.

    The last condition is what stops a sinkhole that died MID-RUN
    from being reported as a sinkhole that logged everything: a
    half-dead sinkhole logs the queries it got and misses the rest.
    """
    intake = FakeNetIntake(task_id, image=image, probe_image=probe_image)
    receipt = {"run_id": intake.run_id,
               "intake_name": intake.intake_name,
               "network": intake.network,
               "sinkhole_live_before": False, "sinkhole_live_after": False,
               "queries": list(queries), "observed": [], "missing": [],
               "pcap_files": [], "pcap_paths": [],
               "pcap_has_dns": False, "reason": "",
               "ok": False}
    try:
        intake.start()
        receipt["sinkhole_live_before"] = intake.sinkhole_live()
        if not receipt["sinkhole_live_before"]:
            receipt["reason"] = ("the sinkhole did not answer before the "
                                 "queries: the run would record an empty "
                                 "list for a sinkhole that never worked")
            return receipt
        for q in queries:
            rc, out = intake.query(q)
            receipt.setdefault("query_results", []).append(
                {"query": q, "rc": rc, "out": out[-200:]})
        # Give the sinkhole a moment to log the queries.
        time.sleep(settle_s)
        receipt["observed"] = intake.observed_queries()
        seen = {q["qname"] for q in receipt["observed"]}
        receipt["missing"] = [q for q in queries if q not in seen]
        # The sinkhole's liveness AFTER the queries, while it is still
        # running.
        receipt["sinkhole_live_after"] = intake.sinkhole_live()
        # NOW the intake is stopped GRACEFULLY, so dpkt flushes the pcap.
        #
        # MEASURED 2026-12-11: the pcap was 0 bytes when it was read
        # while FakeNet-NG was still running.  dpkt's writer buffers,
        # and the buffer is flushed only when the diverter closes --
        # which happens in FakeNet-NG's `finally` block, on a
        # GRACEFUL stop.  So the pcap must be read AFTER the graceful
        # shutdown, not before.  Reading it before is how a capture
        # tool ends up reporting "no DNS in the pcap" about a pcap
        # that holds the DNS.
        intake.stop(graceful=True)
        # Only THIS run's pcap counts.  The directory is wiped at
        # start, so every pcap in it belongs to this run -- but the
        # check is made explicit anyway, because "a pcap somewhere"
        # is not "a pcap of THIS run".
        receipt["pcap_files"] = [os.path.basename(p)
                                 for p in intake.pcaps()]
        # The pcap's FULL PATH, so a consumer does not have to
        # reconstruct the work directory's layout -- and cannot get it
        # wrong.
        receipt["pcap_paths"] = list(intake.pcaps())
        receipt["pcap_has_dns"] = any(intake.pcap_has_dns(p)
                                     for p in intake.pcaps()
                                     if os.path.exists(p))
        problems = []
        if receipt["missing"]:
            problems.append("these queries did NOT land in the sinkhole's "
                            "log: %s" % ", ".join(receipt["missing"]))
        if not receipt["pcap_files"]:
            problems.append("no pcap was written")
        elif not receipt["pcap_has_dns"]:
            problems.append("the pcap holds no DNS packet")
        if not receipt["sinkhole_live_after"]:
            problems.append("the sinkhole stopped answering DURING the run")
        if problems:
            receipt["reason"] = "; ".join(problems)
            return receipt
        receipt["reason"] = ("the sinkhole answered before and after, and "
                              "every query landed in its log with a pcap "
                              "present")
        receipt["ok"] = True
        return receipt
    finally:
        intake.stop(graceful=True)


def leftovers(prefix="g4fn", task_id=None):
    """The containers and networks this module may have left behind.

    MEASURED 2026-12-11: the prefix alone is not enough.  Another
    window's intake carries the SAME prefix, and counting it would
    report the OTHER window's container as this module's leftover --
    which is the same class of error as counting the shared peer.  So
    a task id can be given, and then only THAT task's artefacts are
    counted.
    """
    containers, networks = [], []
    rc, out = _docker(["ps", "-a", "--format", "{{.Names}}"], timeout=120)
    for line in (out or "").splitlines():
        name = line.strip()
        if name.startswith(prefix):
            if task_id is not None and task_id not in name:
                continue
            containers.append(name)
    rc, out = _docker(["network", "ls", "--format", "{{.Name}}"],
                       timeout=120)
    for line in (out or "").splitlines():
        name = line.strip()
        if name.startswith(prefix):
            if task_id is not None and task_id not in name:
                continue
            networks.append(name)
    return {"containers": containers, "networks": networks}


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Hex FakeNet-NG intake")
    ap.add_argument("--task-id", default="g4fakenet")
    ap.add_argument("--query", action="append", default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    queries = tuple(args.query or ["sinkhole-probe.invalid"])
    rec = intake_probe(args.task_id, queries=queries)
    if args.json:
        print(json.dumps(rec, indent=1))
    else:
        print("sinkhole live before : %s" % rec["sinkhole_live_before"])
        print("sinkhole live after  : %s" % rec["sinkhole_live_after"])
        print("queries sent         : %s" % list(queries))
        print("queries observed     : %s"
              % [q["qname"] for q in rec["observed"]])
        print("missing              : %s" % rec["missing"])
        print("pcap files           : %s" % rec["pcap_files"])
        print("pcap has DNS         : %s" % rec["pcap_has_dns"])
        print("reason               : %s" % rec["reason"])
    return 0 if rec["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
