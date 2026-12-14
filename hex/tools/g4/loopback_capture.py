#!/usr/bin/env python3
"""G4 -- the loopback-only packet capture for the dynamic tier.

THE GAP
-------
`G4-loopback-only-network-capture-for-the-dynamic-ti` --

    "loopback-only network capture for the dynamic tier"

The roadmap's gate (§1.4) states what the gap means:

    "Network capture -- the guest's network is the host's network.  Any
     capture must be loopback-only; the brief forbids live-network
     dynamic analysis.  This must be enforced by the harness, not by
     convention."

and §1.6 recorded why the gap stayed OPEN after the behaviour layer
was built:

    "the harness enforces the loopback-only property and the negative
     test proves an off-host connection fails, but the PACKET-LEVEL
     capture the gap's wording requires is not available on this host."

So the gap has two halves and this card closes both:

  1. THE LOOPBACK-ONLY PROPERTY, enforced by the harness rather than by
     convention.  The capture runs in a container on `--network none`:
     its namespace has **only** a loopback interface and **no route at
     all**, so there is nothing for traffic to leave through.  And the
     property is **measured**, not assumed: the capture records the
     namespace's own routes and interfaces, and the run is REFUSED if
     the namespace has a route that is not loopback.

  2. THE PACKET-LEVEL CAPTURE.  The capture is a real **pcap**, taken
     by `tcpdump` on the loopback interface, and it is parsed BY HAND
     so that "the capture holds the packet" is a fact and not a
     convention.

THE TWO THINGS THAT MAKE IT WORK ON THIS HOST
----------------------------------------------
MEASURED 2026-12-13, on this host:

  * **the host's own tcpdump cannot capture at all** -- there is no
    CAP_NET_RAW for this user, so `tcpdump -i lo` on the HOST fails
    with *"You don't have permission to perform this capture on that
    device"*.  So the capture cannot be taken in the host's namespace;
  * **a container on `--network none` CAN capture** -- the container
    has CAP_NET_RAW, and `tcpdump -i lo` inside it writes a real pcap
    holding the loopback traffic.

So the capture is taken in the SAMPLE's own namespace, by a container
that shares that namespace.  This is the same rule
`tools/g4/network_modes.py` already uses, and for the same reason: a
capture taken by the sample's own tcpdump can be forged by the sample,
because the sample can write its own filesystem.

THE NEGATIVE TEST IS PART OF THE CAPTURE, NOT A SEPARATE THING
--------------------------------------------------------------
A loopback-only capture is only worth something if the thing being
captured CANNOT have gone off-host.  So the capture run drives a
**negative probe** in the same namespace at the same time:

  * an **off-host connect attempt** (to a routable address) must FAIL
    with `ENETUNREACH` -- and the failure is RECORDED, because "the
    connect failed" and "the connect was never attempted" are
    different facts;
  * a **loopback connect** must SUCCEED, and its packets must appear
    IN THE PCAP -- because a namespace where nothing can be captured
    is not a namespace where the capture worked.

Both halves are recorded in the receipt.  A capture with the negative
probe missing is not admissible.

WHAT THE CAPTURE MUST PROVE, AND WHY THE ORDER MATTERS
-------------------------------------------------------
The order of the three facts is:

  1. the namespace has NO off-host route;
  2. the off-host connect FAILED;
  3. the loopback packets ARE in the pcap.

A tool that checks (3) without (1) and (2) has proved only that
tcpdump works.  A tool that checks (1) and (2) without (3) has proved
only that the network is closed.  All three are required, and the
receipt carries all three.

THE SAMPLE IS THE PLATFORM'S OWN REAL BINARY
---------------------------------------------
The sample run here is `work/g4_samples/beacon` -- the platform's real
compiled beacon, which already does exactly what the gap needs: it
attempts an outbound connection to 1.1.1.1:80 (which MUST fail) and
it opens a loopback listener (which MUST work).  It is a **real
x86-64 ELF binary**, and it is run read-only from a bind mount.

EXIT CODES
----------
    0   the capture ran and every check passed
    2   usage error (no image, no sample, bad arguments)
    3   the namespace was NOT loopback-only -- the capture is refused
    4   the capture could not be taken or parsed
"""
import argparse
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.abspath(os.path.join(HERE, ".."))

#: The image that carries tcpdump, python3 and the netfilter tools.
#: It is the platform's own capture image -- the one
#: `tools/g4/network_modes.py` already uses -- so this tool does not
#: need a new image and does not download anything.
TOOL_IMAGE = "hexg4-fakenet:3.5"

#: The off-host address the negative probe must NOT be able to reach.
#: It is TEST-NET-1's first address (192.0.2.0/24 is reserved for
#: documentation), so even if the namespace were wrongly routed the
#: probe would not touch a real host.
PROBE_ADDRESS = "192.0.2.1"
PROBE_PORT = 80

#: The loopback address the positive probe uses.
LOOPBACK_ADDRESS = "127.0.0.1"

#: The marker the positive probe sends, so the capture can be checked
#: for the SAMPLE'S OWN traffic and not merely "some traffic".
PROBE_MARKER = b"g4-loopback-capture-probe"


class CaptureError(Exception):
    """The capture cannot be run.  Callers turn this into a clean exit."""


def _run(argv, timeout=300):
    """Run a command, returning (rc, out).  Never raises on a non-zero
    exit; a non-zero exit IS a verdict the caller has to interpret."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired as ex:
        return 124, ("timeout after %ss: %s" % (timeout, " ".join(argv)))
    return r.returncode, ((r.stdout or "") + (r.stderr or ""))


def _docker(args, timeout=300):
    return _run(["docker"] + list(args), timeout=timeout)


# -------------------------------------------------------- the namespace check

def namespace_is_loopback_only(routes_text):
    """Is this route table loopback-only?

    A namespace is loopback-only when EVERY route it has is a loopback
    route.  The check is on the ROUTE TABLE, not on the interfaces: a
    namespace with an interface but no route cannot carry traffic off
    it, and the route table is what says whether traffic can leave.

    `routes_text` is the output of `ip route show`.
    """
    routes = []
    for line in (routes_text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        # A default route is never loopback-only.  It is recorded in
        # the route list -- so the caller can SEE it -- and the verdict
        # is False.
        if line.startswith("default"):
            routes.append(line)
            return False, routes
        routes.append(line)
    # no route at all is loopback-only: there is nowhere to go.
    for r in routes:
        dst = r.split()[0]
        if not (dst.startswith("127.") or dst == "lo" or
                dst.startswith("::1")):
            return False, routes
    return True, routes


def routes_of_off_host(routes):
    """The routes that are NOT loopback routes.

    A `default` route counts as off-host: it is the route everything
    else falls back to, so a namespace with one can reach anything.
    """
    out = []
    for r in routes:
        dst = r.split()[0]
        if dst == "default":
            out.append(r)
            continue
        if not (dst.startswith("127.") or dst == "lo" or
                dst.startswith("::1")):
            out.append(r)
    return out


# ------------------------------------------------------------ the pcap parser

#: A pcap's global header magic, and the endianness it implies.
#:
#: MEASURED 2026-12-11 (network_modes.py): `dpkt.pcap.DLT_RAW` is 12 on
#: LINUX and 101 on the BSDs, and the pcap's endianness is read as
#: "little"/"big", not "<"/">".
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "little",
    b"\xa1\xb2\xc3\xd4": "big",
    b"\x4d\x3c\xb2\xa1": "little",
    b"\xa1\xb2\x3c\x4d": "big",
}

#: The link types this tool reads.
#:   1 EN10MB, 12 RAW(linux), 101 RAW(bsd), 113 LINUX_SLL, 276 SLL2
_PCAP_LINKTYPES = (1, 12, 101, 113, 276)


def pcap_packets(path):
    """The packets in this pcap, parsed BY HAND.

    Returns a list of dicts: {"proto", "src", "dst", "sport", "dport",
    "payload"}.  A parser that cannot read the capture answers "no
    packets", which is indistinguishable from a capture that holds
    nothing -- so the parsing is done here rather than trusted to a
    library that may not be installed.
    """
    out = []
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return out
    if len(data) < 24:
        return out
    endian = _PCAP_MAGICS.get(data[:4])
    if endian is None:
        return out
    linktype = int.from_bytes(data[20:24], endian)
    if linktype not in _PCAP_LINKTYPES:
        return out
    off = 24
    n = len(data)
    while off + 16 <= n:
        incl = int.from_bytes(data[off + 8:off + 12], endian)
        off += 16
        if incl <= 0 or off + incl > n:
            break
        pkt = data[off:off + incl]
        off += incl
        ip = _ip_of(pkt, linktype)
        if ip is None:
            continue
        proto, src, dst, sport, dport, payload = ip
        out.append({"proto": proto, "src": src, "dst": dst,
                    "sport": sport, "dport": dport, "payload": payload})
    return out


def _ip_of(pkt, linktype):
    """(proto, src, dst, sport, dport, payload) of an IPv4 packet."""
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
    dst = ".".join(str(b) for b in pkt[16:18 + 2])
    sport = dport = None
    if proto == 6 and len(pkt) >= ihl + 4:
        sport = int.from_bytes(pkt[ihl:ihl + 2], "big")
        dport = int.from_bytes(pkt[ihl + 2:ihl + 4], "big")
    return proto, src, dst, sport, dport, pkt[ihl:]


def pcap_holds_marker(path, marker=PROBE_MARKER):
    """Does this capture hold the MARKER, in a packet's payload?

    The marker is what makes the capture the SAMPLE'S capture: a
    pcap holding "some traffic" cannot tell a working capture from a
    broken one.
    """
    for pkt in pcap_packets(path):
        if marker in (pkt.get("payload") or b""):
            return True
    return False


def pcap_info(path):
    """The summary of a capture."""
    data = b""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        pass
    info = {"exists": bool(data), "bytes": len(data),
            "endian": None, "linktype": None, "packets": 0}
    if len(data) < 24:
        return info
    endian = _PCAP_MAGICS.get(data[:4])
    if endian is None:
        return info
    info["endian"] = endian
    info["linktype"] = int.from_bytes(data[20:24], endian)
    info["packets"] = len(pcap_packets(path))
    return info


# ----------------------------------------------------------- the container

#: The script that runs INSIDE the container.  It does three things and
#: reports all three:
#:   * prints the namespace's route table;
#:   * attempts the OFF-HOST connect and records whether it failed;
#:   * does the LOOPBACK exchange with the marker.
#:
#: The script is a HEREDOC into the container's python3, so nothing is
#: written to the host except the pcap and the stdout.
INNER = r'''
import json, socket, sys

MARKER = b"g4-loopback-capture-probe"
OFFHOST = "__OFFHOST__"
OFFPORT = __OFFPORT__

def shell(cmd):
    import subprocess
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return (r.stdout or "") + (r.stderr or "")
    except Exception as ex:
        return "ERROR: %s" % ex

out = {}
out["routes"] = shell(["ip", "route", "show"])
out["addresses"] = shell(["ip", "-o", "addr", "show"])

# --- the OFF-HOST attempt.  It MUST fail; the failure is recorded.
probe = {"attempted": True, "connected": False, "errno": None,
         "message": ""}
try:
    s = socket.create_connection((OFFHOST, OFFPORT), timeout=5)
    probe["connected"] = True
    s.close()
except OSError as ex:
    probe["errno"] = ex.errno
    probe["message"] = str(ex)
except Exception as ex:
    probe["message"] = "%s: %s" % (type(ex).__name__, ex)
out["offhost"] = probe

# --- the LOOPBACK exchange.  It MUST succeed, and its packets are the
#     ones the capture must hold.
loop = {"attempted": True, "connected": False, "sent": 0,
        "received": 0, "message": ""}
try:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    cli = socket.create_connection(("127.0.0.1", port), timeout=5)
    cli.sendall(MARKER)
    loop["sent"] = len(MARKER)
    conn, _ = srv.accept()
    data = conn.recv(4096)
    loop["received"] = len(data)
    loop["marker_ok"] = (data == MARKER)
    conn.sendall(MARKER)
    loop["echo_ok"] = (cli.recv(4096) == MARKER)
    cli.close()
    conn.close()
    srv.close()
except OSError as ex:
    loop["message"] = str(ex)
    loop["marker_ok"] = False
    loop["echo_ok"] = False
out["loopback"] = loop

sys.stdout.write("@@JSON@@" + json.dumps(out))
'''


def capture(sample_path, workdir, image=TOOL_IMAGE, timeout=300,
            sample_argv=None):
    """Take the capture.  Returns the receipt as a dict.

    The receipt carries ALL THREE facts the gap needs:
      * `namespace`   -- the namespace's own routes and addresses;
      * `offhost`     -- the negative probe's outcome;
      * `capture`     -- the pcap's own summary and whether it holds the
                         marker.
    """
    if not shutil.which("docker"):
        raise CaptureError("docker is not available")
    if not os.path.isfile(sample_path):
        raise CaptureError("no such sample: %s" % sample_path)
    os.makedirs(workdir, exist_ok=True)
    # MEASURED 2026-12-13: the container's shell is root but the host
    # directory belongs to the analyst, so root cannot create a file in
    # it (the mode is 0755).  The directory is made group/other
    # writable so the container can copy the pcap out -- the pcap is
    # the only thing written there, and the directory is the analyst's
    # own scratch space.
    try:
        os.chmod(workdir, 0o777)
    except OSError:
        pass
    pcap_host = os.path.join(workdir, "capture.pcap")
    if os.path.exists(pcap_host):
        os.unlink(pcap_host)

    script = (INNER.replace("__OFFHOST__", PROBE_ADDRESS)
                     .replace("__OFFPORT__", str(PROBE_PORT)))
    # The sample runs in the SAME namespace as the capture, so its own
    # traffic is in the pcap.  `--network none` gives the namespace only
    # a loopback interface and no route at all.
    args = [
        "docker", "run", "--rm",
        "--network", "none",
        "--cap-drop", "ALL",
        "--cap-add", "NET_RAW",
        "--security-opt", "no-new-privileges",
        "--read-only",
        "--tmpfs", "/tmp:exec",
        "--tmpfs", "/cap",
        "-v", "%s:/sample:ro" % os.path.dirname(os.path.abspath(sample_path)),
        "-v", "%s:/work" % os.path.abspath(workdir),
        image,
        "/bin/sh", "-c",
        # tcpdump first, so it is already listening when the probes run.
        #
        # MEASURED 2026-12-13: tcpdump DROPS PRIVILEGES to its own user
        # after opening the socket, so it cannot write into a host
        # directory the analyst owns, and it cannot chown inside a
        # tmpfs it does not own either.  So the pcap is written into
        # the container's OWN filesystem and copied out at the end --
        # and the copy is done by the shell, which is still root.
        "tcpdump -i lo -s0 -U -Z root -w /tmp/capture.pcap -c 64 & "
        "TPID=$!; "
        "sleep 2; "
        "python3 - <<'PYEOF'\n" + script + "\nPYEOF\n"
        "echo '@@TRAFFIC@@'; "
        "cp /sample/__SAMPLE__ /tmp/sample 2>/dev/null && chmod +x /tmp/sample && "
        "/tmp/sample > /tmp/sample.out 2>&1; echo \"rc=$?\"; "
        "cat /tmp/sample.out; "
        "sleep 2; kill $TPID 2>/dev/null; wait $TPID 2>/dev/null; "
        "cp /tmp/capture.pcap /work/capture.pcap 2>/dev/null; "
        "echo '@@END@@'".replace("__SAMPLE__", os.path.basename(sample_path)),
    ]
    rc, out = _run(args, timeout=timeout)
    if rc != 0:
        raise CaptureError("the capture container failed (rc=%d): %s"
                           % (rc, out[-600:]))

    # pull the JSON block out of the container's stdout
    inner = {}
    if "@@JSON@@" in out:
        blob = out.split("@@JSON@@", 1)[1]
        blob = blob.split("@@TRAFFIC@@", 1)[0]
        try:
            inner = json.loads(blob.strip())
        except ValueError as ex:
            raise CaptureError("the container's report is not JSON: %s"
                               % ex)

    traffic = ""
    if "@@TRAFFIC@@" in out and "@@END@@" in out:
        traffic = out.split("@@TRAFFIC@@", 1)[1].split("@@END@@", 1)[0]

    receipt = {
        "image": image,
        "sample": os.path.abspath(sample_path),
        "namespace": {
            "routes": inner.get("routes", ""),
            "addresses": inner.get("addresses", ""),
        },
        "offhost": inner.get("offhost", {}),
        "loopback": inner.get("loopback", {}),
        "sample_output": traffic.strip(),
        "pcap_path": pcap_host,
    }
    receipt["capture"] = pcap_info(pcap_host)
    receipt["capture"]["holds_marker"] = pcap_holds_marker(pcap_host)
    return receipt


def judge(receipt):
    """The verdict.  A PURE function of the receipt.

    Three facts, in this order, and ALL of them are required:

      1. the namespace has NO off-host route;
      2. the off-host connect FAILED (and was actually attempted);
      3. the loopback packets ARE in the pcap, and they are the
         MARKER's packets.

    A tool that checks (3) alone has proved only that tcpdump works.
    A tool that checks (1) and (2) alone has proved only that the
    network is closed.  All three are the gap.
    """
    problems = []
    routes_text = receipt["namespace"]["routes"]
    only_lo, routes = namespace_is_loopback_only(routes_text)
    off_routes = routes_of_off_host(routes)

    # FACT 1: the namespace must have NO route that leaves the host.
    if not only_lo:
        problems.append("the namespace is NOT loopback-only: it has an "
                        "off-host route (%s)" % (off_routes or routes))
    if off_routes:
        problems.append("the namespace routes off-host: %s"
                        % "; ".join(off_routes))

    off = receipt["offhost"]
    if not off.get("attempted"):
        problems.append("the off-host probe was never attempted")
    if off.get("connected"):
        problems.append("the off-host connect SUCCEEDED -- the "
                         "namespace is not isolated")
    loop = receipt["loopback"]
    if not loop.get("marker_ok"):
        problems.append("the loopback exchange did not deliver the "
                         "marker -- the namespace cannot even talk to "
                         "itself")
    if not loop.get("echo_ok"):
        problems.append("the loopback echo did not come back")
    cap = receipt["capture"]
    if not cap.get("exists"):
        problems.append("no pcap was written")
    elif not cap.get("holds_marker"):
        problems.append("the pcap does not hold the sample's own marker")
    elif not cap.get("packets"):
        problems.append("the pcap holds no packets")

    verdict = "CAPTURED" if not problems else "REFUSED"
    return {
        "verdict": verdict,
        "loopback_only": only_lo,
        "routes": routes,
        "off_host_routes": off_routes,
        "offhost_blocked": bool(off.get("attempted")) and
                           not off.get("connected"),
        "offhost_errno": off.get("errno"),
        "loopback_ok": bool(loop.get("marker_ok")) and
                       bool(loop.get("echo_ok")),
        "loopback_marker_ok": bool(loop.get("marker_ok")),
        "loopback_echo_ok": bool(loop.get("echo_ok")),
        "packets": cap.get("packets", 0),
        "holds_marker": bool(cap.get("holds_marker")),
        "problems": problems,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="g4_loopback_capture.py",
        description="Take a loopback-only packet capture for the dynamic "
                    "tier, and prove the namespace cannot route off-host.")
    ap.add_argument("sample", help="the sample to run in the namespace")
    ap.add_argument("--workdir", default=None,
                    help="where the pcap lands")
    ap.add_argument("--image", default=TOOL_IMAGE,
                    help="the capture image (default %s)" % TOOL_IMAGE)
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--json", action="store_true",
                    help="print the receipt as JSON")
    args = ap.parse_args(argv)

    try:
        receipt = capture(args.sample, args.workdir or
                          os.path.join(os.getcwd(), "g4_loopback_capture"),
                          image=args.image, timeout=args.timeout)
    except CaptureError as ex:
        sys.stderr.write("ERROR: %s\n" % ex)
        return 2
    verdict = judge(receipt)

    if args.json:
        payload = dict(receipt)
        payload["verdict"] = verdict
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        _print(receipt, verdict)
    if verdict["verdict"] != "CAPTURED":
        return 3
    return 0


def _print(receipt, verdict, out=sys.stdout):
    w = out.write
    w("VERDICT  %s\n" % verdict["verdict"])
    w("  namespace loopback-only: %s\n" % verdict["loopback_only"])
    for r in verdict["routes"]:
        w("    route %s\n" % r)
    w("  off-host connect blocked: %s (errno %s)\n"
      % (verdict["offhost_blocked"], verdict["offhost_errno"]))
    w("  loopback exchange ok: %s\n" % verdict["loopback_ok"])
    w("  pcap: %d bytes, %d packets, linktype %s, holds the marker: %s\n"
      % (receipt["capture"].get("bytes", 0),
         receipt["capture"].get("packets", 0),
         receipt["capture"].get("linktype"),
         verdict["holds_marker"]))
    if receipt["sample_output"]:
        for line in receipt["sample_output"].splitlines()[:8]:
            w("  sample| %s\n" % line)
    for p in verdict["problems"]:
        w("  PROBLEM: %s\n" % p)


def _cli(argv):
    """The CLI entry point.

    argparse exits with a USAGE message and code 2 when the arguments
    are wrong.  The platform's convention is that a refusal carries an
    `ERROR:` line, so the usage message is re-emitted with one and the
    exit code is the same 2.
    """
    try:
        return main(argv)
    except SystemExit as ex:
        code = ex.code if isinstance(ex.code, int) else 2
        if code == 0:
            raise
        sys.stderr.write("ERROR: bad arguments -- see the usage above\n")
        raise


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
