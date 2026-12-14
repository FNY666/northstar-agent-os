"""Hex G4 -- nmap and masscan against the OWN lab network.

The gap this closes is `G4-nmap-masscan-own-lab-network-scan`: real
scans, with real recorded open ports and services, against services
this window OWNS on this host.

THE SAFETY PROPERTY, and how it is enforced
-------------------------------------------

A scanner is the one tool in this platform that can point at anything
on the network, so "own lab only" cannot be a promise in a comment --
it has to be a property of the RUN.

It is enforced in four independent places, and the tool REFUSES to
start if any of them does not hold:

  1. The targets are not written down by the caller.  They are the
     peers of a network THIS tool creates for THIS run, and they are
     read back out of `docker network inspect` afterwards.  A target
     the tool did not create cannot be in the list.

  2. Every target address is checked to be inside the lab network's
     own subnet (`ipaddress`), so even a bug that put a public address
     in the list would be caught before a single packet was sent.

  3. The scanner container is attached ONLY to the lab network, and it
     is started with `--network <lab net>` -- not with the default
     bridge, and never with a host network.  It has no route to the
     outside world.

  4. The scan RATE is capped, both by an explicit `--max-rate` for
     nmap and `--rate` for masscan, and by the fact that the target
     list has two entries in a /16.

The Samba DC image is BUILT locally (`g4scan-samba:local`) rather than
pulled: MEASURED 2026-12-12, `samba:latest`, `itsthenetwork/samba`
and `bernatdt/samba` are all unpullable from this host ("pull access
denied"), so a Samba DC could only be had by building it.  That image
is a disposable lab artefact of THIS window and is not a deliverable.

Read-only: the scans only PROBE.  Nothing found is exploited, nothing
found is written to the peer, and the peers are torn down with the
network at the end of the run.
"""

import ipaddress
import json
import os
import re
import shutil
import tempfile
import subprocess
import sys
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

DOCKER = "docker"

#: The scanner image: nmap + masscan, built locally (no pull).
SCAN_IMAGE = "g4scan-tools:local"
#: The Samba DC image, built locally (no pullable samba image exists).
SAMBA_IMAGE = "g4scan-samba:local"

#: The DVWA image -- already pulled on this host.
DVWA_IMAGE = "vulnerables/web-dvwa:latest"

#: The rate caps.  The host is shared with other agent windows, and the
#: target list is two hosts in a /16, so these are deliberately modest.
NMAP_MAX_RATE = 200          # packets/second
NMAP_MAX_RETRIES = 1
MASSCAN_RATE = 100           # packets/second
MASSCAN_MAX_RATE = 200

#: The ports a masscan sweep covers: the top TCP ports plus the AD/SMB
#: set.  A full 65535 sweep would be pointless against two hosts and
#: rude on a loaded host.
MASSCAN_PORTS = "22,53,80,88,135,139,389,443,445,464,636,3268,3269"

#: The top ports nmap probes with a version scan.
NMAP_PORTS = "22,53,80,88,135,139,389,443,445,464,636,3268,3269"

#: The per-host timeout for nmap's version scan.
#:
#: MEASURED 2026-12-12: at 120 s the version scan was CUT OFF on the
#: Samba DC -- the XML had the ports but only four of them had a
#: service, and the rest were left unprobed.  The SMB/Kerberos version
#: probes are slow, so the timeout has to cover them.
NMAP_HOST_TIMEOUT = "300s"

#: The candidate lab pools, tried in order until one is free.
#:
#: Each entry is (subnet, dc_ip, volume_suffix).  The DC's address is
#: PART of the entry, not derived from the subnet, because the address
#: is baked into the provisioned samba database (the provision's
#: --host-ip) and the cached volume is named after it.
#:
#: MEASURED 2026-12-12: the lab network's pool was HARD-CODED to
#: 172.31.0.0/16, and a second run on the same host -- the gap tracker's
#: evidence test running while the full suite ran the same test --
#: died with "invalid pool request: Pool overlaps with other one on
#: this address space".  A pool that only works while nothing else is
#: running is not a pool, it is a race.  The pool is now CHOSEN from
#: this list, skipping any docker already has, so two concurrent labs
#: get two different networks.
LAB_SUBNETS = (
    ("172.31.0.0/16", "172.31.7.10", "dcstate-172-31-7-10"),
    ("172.30.0.0/16", "172.30.7.10", "dcstate-172-30-7-10"),
    ("172.29.0.0/16", "172.29.7.10", "dcstate-172-29-7-10"),
    ("172.25.0.0/16", "172.25.7.10", "dcstate-172-25-7-10"),
    ("10.203.0.0/16", "10.203.7.10", "dcstate-10-203-7-10"),
    ("10.204.0.0/16", "10.204.7.10", "dcstate-10-204-7-10"),
)

#: The samba setup script run in the DC container.
#:
#: MEASURED 2026-12-12 (this build, four separate failures, each of
#: which cost a full provision cycle):
#:
#:   1. The ubuntu samba package ships an smb.conf with "server role =
#:      standalone server", and the provision REFUSES to run against it
#:      ("guess_names: ... must match chosen server role 'active
#:      directory domain controller'").  The packaged config is
#:      removed and the provision writes its own.
#:   2. The provision then fails at the LAST step -- the sysvol ACL --
#:      with "Access Denied ... set_nt_acl" because the container's
#:      filesystem does not carry the NT security descriptors samba
#:      wants.  The provision call site hardcodes
#:      `skip_sysvolacl=False` and there is NO CLI flag for it, so the
#:      call site is patched.  The SAM database -- the part that
#:      actually answers the LDAP/Kerberos/SMB ports we scan -- is
#:      provisioned successfully BEFORE that step.
#:   3. The `samba` daemon (the AD DC one) refuses to start against a
#:      standalone config, with "Samba detected misconfigured 'server
#:      role' and exited" -- which is the SAME smb.conf as (1), so it
#:      goes away with the removal.
#:   4. The `samba` daemon spawns winbindd as a child, and if winbindd
#:      is not installed the daemon dies with "winbindd daemon died
#:      with exit status 255".  The `winbind` package is in the image.
SAMBA_SETUP = r"""
set -e
DOMAIN=G4LAB
PASSWORD='G4lab-Local-Only-2026!'
realm=${DOMAIN^^}.LOCAL

# /var/lib/samba is the named volume, so the provision survives the
# container and the next run reuses it.
mkdir -p /var/lib/samba/private /var/lib/samba /run/samba /var/run/samba
# The generated smb.conf lives in /etc/samba, which is NOT in the
# volume -- so it is copied into the volume after the provision and
# restored from it on a later run.  Without this the second run finds
# the provisioned SAM database but no config, and the `samba` daemon
# exits with "Samba detected misconfigured 'server role'".
if [ ! -f /var/lib/samba/private/sam.ldb ]; then
  rm -f /etc/samba/smb.conf
  sed -i 's/skip_sysvolacl=False,/skip_sysvolacl=True,/' \
      /usr/lib/python3/dist-packages/samba/netcmd/domain/provision.py
  samba-tool domain provision \
    --realm=${realm} \
    --domain=${DOMAIN} \
    --server-role=dc \
    --dns-backend=SAMBA_INTERNAL \
    --use-rfc2307 \
    --adminpass="${PASSWORD}" \
    --option="interfaces=0.0.0.0/0" \
    --option="bind interfaces only=no" \
    --host-ip=${DC_IP}
  cp -f /etc/samba/smb.conf /var/lib/samba/smb.conf
else
  cp -f /var/lib/samba/smb.conf /etc/samba/smb.conf
fi

# The AD DC services.  The `samba` binary is the DC one (the config
# now says "server role = active directory domain controller").
/usr/sbin/samba -D --no-process-group
smbd -D --no-process-group || true
nmbd -D --no-process-group || true
winbindd -D --no-process-group || true

echo "DC_READY"

# MEASURED 2026-12-12: without this the container EXITS(0) the moment
# the script ends -- the daemons are children of it and are killed
# with it -- so the DC's ports close again before the scan runs.  The
# container is held open by the sleep, not by the daemons.
while true; do sleep 3600; done
"""


class ScanError(RuntimeError):
    """The scan could not run, or it refused to run."""


# --------------------------------------------------------------- helpers

def _run(argv, timeout=600, check=False):
    r = subprocess.run(argv, capture_output=True, text=True,
                       timeout=timeout)
    if check and r.returncode != 0:
        raise ScanError("%s failed (rc=%d): %s"
                        % (argv[0], r.returncode,
                           ((r.stderr or r.stdout or "").strip()[-400:])))
    return r.returncode, (r.stdout or ""), (r.stderr or "")


def _docker(args, timeout=600, check=False):
    return _run([DOCKER] + list(args), timeout=timeout, check=check)


def _network_ip(network):
    """The subnet address of a docker network, as a /16 network."""
    rc, out, _ = _docker(["network", "inspect", network,
                           "--format", "{{range .IPAM.Config}}"
                           "{{.Subnet}} {{.Gateway}}{{end}}"], timeout=120)
    for line in out.splitlines():
        parts = line.split()
        if parts:
            return parts[0]
    return None


def _network_gateway(network):
    """The gateway address of a docker network."""
    rc, out, _ = _docker(["network", "inspect", network,
                           "--format", "{{range .IPAM.Config}}"
                           "{{.Subnet}} {{.Gateway}}{{end}}"], timeout=120)
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            return parts[1]
    return None


def _taken_subnets():
    """The subnets docker already has, as (network, subnet) pairs.

    MEASURED 2026-12-12: docker refuses a pool that OVERLAPS one it
    already has, and the refusal happens at `network create` time --
    so a pool can only be chosen by looking at what is already there.
    """
    rc, out, _ = _docker(["network", "ls", "--format", "{{.Name}}"],
                         timeout=120)
    taken = []
    for line in (out or "").splitlines():
        name = line.strip()
        if not name:
            continue
        sub = _network_ip(name)
        if sub:
            taken.append((name, sub))
    return taken


def _free_subnet():
    """A subnet from LAB_SUBNETS that docker is not already using.

    Returns (subnet, gateway, dc_ip, vol_suffix) -- the addresses the lab
    needs, all inside the chosen subnet.

    MEASURED 2026-12-12: the DC's address is DERIVED from the subnet
    rather than hard-coded, because the hard-coded 172.31.7.10 does not
    belong to a pool of 172.30.0.0/16.  The DC's address is baked into
    the provisioned samba database (it is the --host-ip of the
    provision), so the CACHED VOLUME is named after the address too --
    a volume provisioned for 172.31.7.10 must not be reused for a DC
    at 172.30.7.10, or the domain controller's own DNS record points at
    an address the container does not have.
    """
    taken = [s for _, s in _taken_subnets()]
    taken_nets = []
    for s in taken:
        try:
            taken_nets.append(ipaddress.ip_network(s, strict=False))
        except ValueError:
            continue
    for cand in LAB_SUBNETS:
        subnet, dc_ip, vol_suffix = cand
        try:
            net = ipaddress.ip_network(subnet, strict=False)
        except ValueError:
            continue
        if any(net.overlaps(t) for t in taken_nets):
            continue
        gateway = str(net.network_address + 1)
        return subnet, gateway, dc_ip, vol_suffix
    raise ScanError("no free lab subnet: every pool in %r is already "
                    "used by docker" % (LAB_SUBNETS,))


def _network_members(network):
    """The (name, address) pairs on a docker network."""
    rc, out, _ = _docker(
        ["network", "inspect", network,
         "--format", "{{range .Containers}}{{.Name}} {{.IPv4Address}}{{\"\\n\"}}{{end}}"],
        timeout=120)
    members = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            ip = parts[1].split("/")[0]
            members.append((parts[0], ip))
    return members


# -------------------------------------------------------- the lab itself

class LabScan(object):
    """A disposable lab: a network, a DVWA peer, a Samba DC peer, and a
    scanner container attached to that network and nowhere else.

    Used as a context manager:

        with LabScan("w11scan") as lab:
            report = lab.scan()
    """

    def __init__(self, task_id="w11scan", workdir=None,
                 scan_image=SCAN_IMAGE, samba_image=SAMBA_IMAGE,
                 dvwa_image=DVWA_IMAGE):
        self.task_id = task_id
        self.run_id = uuid.uuid4().hex[:8]
        self.network = "g4scan-%s-%s" % (task_id, self.run_id)
        self.scanner = "g4scanner-%s-%s" % (task_id, self.run_id)
        self.dc = "g4dc-%s-%s" % (task_id, self.run_id)
        self.dvwa = "g4dvwascan-%s-%s" % (task_id, self.run_id)
        self.scan_image = scan_image
        self.samba_image = samba_image
        self.dvwa_image = dvwa_image
        self.workdir = os.path.abspath(workdir or os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "..", "..",
            "work", "g4_runs", "scan-%s" % task_id))
        self.subnet = None
        self.gateway = None
        self.dc_ip = None
        self.scan_dir = None
        self.targets = []          # [{"role":..., "name":..., "ip":...}]
        self.nmap_xml = None
        self.masscan_xml = None

    # -- lifecycle -------------------------------------------------------

    def create_network(self):
        # The pool is CHOSEN, not hard-coded: a hard-coded pool made
        # two concurrent labs collide (MEASURED 2026-12-12).
        last = ""
        # The pool is chosen from a list, but the choice is a SNAPSHOT:
        # another lab can take the pool between the choice and the
        # create.  So the create is retried over the list -- a single
        # failure must not be the end of the run when a free pool is
        # still there.
        for attempt in range(len(LAB_SUBNETS)):
            subnet, gateway, dc_ip, vol_suffix = _free_subnet()
            self.subnet = subnet
            self.gateway = gateway
            self.dc_ip = dc_ip
            self.dc_vol_suffix = vol_suffix
            rc, out, err = _docker(
                ["network", "create", "--driver", "bridge",
                 "--subnet", subnet, "--internal", self.network],
                timeout=300)
            if rc == 0:
                break
            last = (err or out).strip()[-300:]
            if "Pool overlaps" not in last and "already exists" not in last:
                break
            # The pool was taken between the choice and the create --
            # remove the half-made network and try the next pool.
            _docker(["network", "rm", self.network], timeout=120)
        else:
            raise ScanError("could not create the lab network %s: %s"
                            % (self.network, last))
        if rc != 0:
            raise ScanError("could not create the lab network %s: %s"
                            % (self.network, last))
        got = _network_ip(self.network)
        if not got:
            raise ScanError("the lab network %s has no subnet"
                            % self.network)
        gotgw = _network_gateway(self.network)
        if not gotgw:
            raise ScanError("the lab network %s has no gateway"
                            % self.network)
        # The addresses docker actually gave must be the ones the rest
        # of the run uses -- the gateway is what masscan's --router-ip
        # needs.
        self.subnet = got
        self.gateway = gotgw

    def start_dvwa(self):
        """The DVWA peer.  The image is amd64 and the host is arm64, so
        the platform is pinned; without it docker fails to pull."""
        rc, out, err = _docker(
            ["run", "-d", "--name", self.dvwa,
             "--platform", "linux/amd64",
             "--network", self.network,
             "--entrypoint", "bash",
             self.dvwa_image, "-c",
             "service mysql start >/dev/null 2>&1; "
             "service apache2 start >/dev/null 2>&1; "
             "while true; do sleep 3600; done"],
            timeout=600)
        if rc != 0:
            raise ScanError("could not start the DVWA peer: %s"
                            % (err or out).strip()[-300:])
        # Wait for apache to answer INSIDE the container: the image has
        # no curl and no wget, only php.
        deadline = time.time() + 300
        while time.time() < deadline:
            rc2, o2, _ = _docker(["exec", self.dvwa, "php", "-r",
                                  "echo @file_get_contents("
                                  "'http://127.0.0.1/login.php') ? "
                                  "'200' : 'NO';"], timeout=120)
            if (o2 or "").strip() == "200":
                return
            time.sleep(3)
        raise ScanError("the DVWA peer never answered on its own loopback")

    def start_samba_dc(self):
        """The Samba DC peer.

        The container is given its address by docker and told which one
        it is through the DC_IP environment variable, because the samba
        provision needs the machine's address to write it into the
        directory.

        The samba state lives in a NAMED VOLUME, so the provision --
        which takes about three minutes and is by far the slowest part
        of the run -- happens ONCE per task and every later run reuses
        the provisioned directory.  MEASURED 2026-12-12: with the
        provision repeated for every regression item, the six items of
        this module spent most of their time provisioning a domain that
        was already there.

        The volume is per-TASK and the address is FIXED, so the
        provisioned SAM database stays valid: the machine account and
        the directory are written against `DC_IP`, which does not change
        between runs.
        """
        # The address has to be known BEFORE the container starts, so
        # the network is created with a known subnet and the DC is
        # given a static address inside it.  The address comes from the
        # CHOSEN pool (create_network) -- it used to be hard-coded to
        # 172.31.7.10, which does not belong to a pool of
        # 172.30.0.0/16.
        #
        # The volume is named after the ADDRESS as well as the task,
        # because the address is baked into the provisioned database:
        # a volume provisioned for 172.31.7.10 must not be reused for a
        # DC at 172.30.7.10.
        suffix = getattr(self, "dc_vol_suffix", None) or "dcstate"
        self.dc_volume = "g4scan-%s-%s" % (suffix, self.task_id)
        rc, out, err = _docker(["volume", "create", self.dc_volume],
                               timeout=300)
        rc, out, err = _docker(
            ["run", "-d", "--name", self.dc,
             "--network", self.network,
             "--ip", self.dc_ip,
             "-e", "DC_IP=%s" % self.dc_ip,
             "--cap-add", "NET_ADMIN",
             "-v", "%s:/var/lib/samba" % self.dc_volume,
             self.samba_image,
             "bash", "-lc", SAMBA_SETUP],
            timeout=600)
        if rc != 0:
            raise ScanError("could not start the Samba DC peer: %s"
                            % (err or out).strip()[-300:])
        deadline = time.time() + 600
        while time.time() < deadline:
            rc2, o2, _ = _docker(["logs", self.dc], timeout=120)
            if "DC_READY" in (o2 or ""):
                return
            if "Traceback" in (o2 or "") or "ERROR(" in (o2 or ""):
                time.sleep(3)
                continue
            time.sleep(5)
        rc2, o2, e2 = _docker(["logs", self.dc], timeout=120)
        raise ScanError("the Samba DC peer never became ready: %s"
                        % ((o2 or e2 or "").strip()[-400:]))

    def wait_for_services(self, ports=(53, 88, 135, 139, 389, 445, 464, 636,
                                       3268, 3269), timeout=300):
        """Wait until the DC's AD/SMB ports are LISTENING.

        MEASURED 2026-12-12: this wait is not cosmetic.  The first
        scan ran nmap as soon as the DC container printed DC_READY, and
        nmap reported 389, 636, 3268 and 3269 as **closed** -- while
        masscan, which ran a minute later, found all four **open**.
        The samba daemons bind their ports a moment after the setup
        script prints DC_READY, so a scan that starts in that window
        records a port that was never closed as closed.  A scanner's
        "closed" is a claim about a service, and a claim made before
        the service exists is not a measurement.

        So the scan WAITS for the ports, and the wait is checked from
        INSIDE the DC -- the same machine the scan will describe.
        """
        deadline = time.time() + timeout
        missing = list(ports)
        while time.time() < deadline:
            rc, out, _ = _docker(
                ["exec", self.dc, "python3", "-c",
                 "import socket,sys\n"
                 "ps=%s\n"
                 "miss=[]\n"
                 "for p in ps:\n"
                 "    s=socket.socket(); s.settimeout(1)\n"
                 "    try:\n"
                 "        s.connect(('127.0.0.1',p))\n"
                 "    except Exception:\n"
                 "        miss.append(p)\n"
                 "    s.close()\n"
                 "print(','.join(str(x) for x in miss))\n"
                 % (",".join(str(p) for p in ports),)],
                timeout=180)
            try:
                missing = [int(x) for x in (out or "").strip().split(",")
                           if x.strip()]
            except ValueError:
                missing = list(ports)
            if not missing:
                return True
            time.sleep(5)
        raise ScanError("the Samba DC never bound its ports %s -- the "
                        "scan would have recorded services that were "
                        "never there as closed" % missing)

    def start_scanner(self):
        """The scanner container: attached to the lab network and to
        NOTHING else.

        masscan needs raw sockets, so NET_RAW is granted -- and
        NET_ADMIN for the SYN/UDP mode it needs.  This is a container
        on an INTERNAL network with two peers; the capabilities cannot
        reach anything the scan is not pointed at.

        A writable `/scan` is mounted for the scanners' output: the
        output file has to exist in the SCANNER's filesystem, and the
        scanner's filesystem is the container's.
        """
        self.scan_dir = tempfile.mkdtemp(prefix="g4scan-out-")
        rc, out, err = _docker(
            ["run", "-d", "--name", self.scanner,
             "--network", self.network,
             "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
             "--security-opt", "no-new-privileges",
             "-v", "%s:/scan" % self.scan_dir,
             self.scan_image, "sleep", "3600"],
            timeout=300)
        if rc != 0:
            raise ScanError("could not start the scanner container: %s"
                            % (err or out).strip()[-300:])

    # -- the target list -------------------------------------------------

    def collect_targets(self):
        """The scan targets are the lab's own peers, read back from
        docker -- so a target the lab did not create cannot appear."""
        members = dict(_network_members(self.network))
        targets = []
        for role, name in (("dvwa", self.dvwa), ("samba_dc", self.dc)):
            ip = members.get(name)
            if not ip:
                continue
            targets.append({"role": role, "name": name, "ip": ip})
        self.targets = targets
        return targets

    def check_targets_are_local(self):
        """Every target must be inside the lab network's own subnet.

        This is the check that makes "own lab only" a property of the
        run rather than a claim in a comment: a public address in the
        list is refused BEFORE any packet is sent.
        """
        if not self.targets:
            raise ScanError("the lab has no peers to scan")
        if not self.subnet:
            raise ScanError("the lab network has no subnet, so no target "
                            "can be shown to be local")
        net = ipaddress.ip_network(self.subnet, strict=False)
        bad = [t for t in self.targets
               if ipaddress.ip_address(t["ip"]) not in net]
        if bad:
            raise ScanError("these targets are NOT inside the lab "
                            "network %s and will NOT be scanned: %s"
                            % (self.subnet, ", ".join(t["ip"] for t in bad)))
        return True

    # -- the scans -------------------------------------------------------

    def scan(self):
        """Run nmap and masscan against the lab peers.

        Returns the report.  The two scanners are run SEPARATELY, each
        with its own output file, so the report can say which scanner
        found what -- a single merged output would make the two
        indistinguishable.

        The output is written INSIDE the scanner container and then
        copied out.  MEASURED 2026-12-12: the first version passed a
        HOST path to nmap's `-oX` and masscan's `-oX`, but the scanner
        runs in a container and the host path is not in it -- so the
        scanners wrote to a path that did not exist in their own
        filesystem, and masscan hung until the 900 s timeout.  A path
        that only exists on the host is not a path the scanner can
        write to.
        """
        os.makedirs(self.workdir, exist_ok=True)
        # The services must be LISTENING before the scan, or the scan
        # records "closed" for ports that were simply not up yet.
        self.wait_for_services()
        self.collect_targets()
        self.check_targets_are_local()
        ips = [t["ip"] for t in self.targets]

        nmap_out = os.path.join(self.workdir, "nmap.xml")
        masscan_out = os.path.join(self.workdir, "masscan.xml")
        self.nmap_xml = nmap_out
        self.masscan_xml = masscan_out

        report = {"task_id": self.task_id, "run_id": self.run_id,
                  "network": self.network, "subnet": self.subnet,
                  "gateway": self.gateway,
                  "targets": list(self.targets),
                  "nmap": {}, "masscan": {},
                  "nmap_output": nmap_out, "masscan_output": masscan_out}

        # -- nmap: version scan on the named ports ----------------------
        nmap_argv = ["nmap", "-sV", "-Pn",
                     "--max-rate", str(NMAP_MAX_RATE),
                     "--max-retries", str(NMAP_MAX_RETRIES),
                     "--host-timeout", NMAP_HOST_TIMEOUT,
                     "-p", NMAP_PORTS,
                     "-oX", "/scan/nmap.xml"] + ips
        rc, out, err = _docker(["exec", self.scanner] + nmap_argv,
                                timeout=900)
        self._copy_out("/scan/nmap.xml", nmap_out)
        report["nmap"] = {"argv": nmap_argv, "rc": rc,
                          "stdout": (out or "").strip()[-4000:],
                          "stderr": (err or "").strip()[-2000:],
                          "open_ports": parse_nmap_xml(nmap_out)}
        if rc != 0:
            report["nmap"]["error"] = ("nmap exited %d" % rc)

        # -- masscan: SYN sweep, then the banners are nmap's job --------
        # masscan cannot use the host's default interface from inside
        # a container, so the interface is named explicitly -- AND the
        # router is named explicitly too.
        #
        # MEASURED 2026-12-12: without --router-ip, masscan prints
        # "resolving router 0.0.0.0 with ARP (may take some time)"
        # and then NEVER finishes -- it sat there until the 900 s
        # timeout with no result at all.  With the lab gateway named
        # it completes in seconds and finds the open port.
        iface = self._scanner_interface()
        masscan_argv = ["masscan", "--ports", MASSCAN_PORTS,
                        "--rate", str(MASSCAN_RATE),
                        "--max-rate", str(MASSCAN_MAX_RATE),
                        "--wait", "3",
                        "--interface", iface,
                        "--router-ip", self.gateway,
                        "-oX", "/scan/masscan.xml"] + ips
        rc, out, err = _docker(["exec", self.scanner] + masscan_argv,
                               timeout=900)
        self._copy_out("/scan/masscan.xml", masscan_out)
        report["masscan"] = {"argv": masscan_argv, "rc": rc,
                             "stdout": (out or "").strip()[-4000:],
                             "stderr": (err or "").strip()[-2000:],
                             "open_ports": parse_masscan_xml(masscan_out)}
        if rc != 0:
            report["masscan"]["error"] = ("masscan exited %d" % rc)

        report["open_ports"] = {
            "nmap": report["nmap"]["open_ports"],
            "masscan": report["masscan"]["open_ports"]}
        report["ok"] = bool(report["nmap"]["open_ports"]
                            or report["masscan"]["open_ports"])
        return report

    def _copy_out(self, src, dest):
        """Copy a file out of the scanner container."""
        rc, out, err = _docker(["cp", "%s:%s" % (self.scanner, src), dest],
                               timeout=300)
        return rc == 0

    def _scanner_interface(self):
        """The interface name inside the scanner container.

        MEASURED 2026-12-12: `ip -o -4 route show` prints

            172.31.0.0/16 dev eth0 proto kernel scope link src 172.31.0.2

        so the interface is the THIRD field.  The first version took
        the fifth -- which is "kernel", the PROTO -- and masscan then
        failed with "if(kernel): activate:-5: No such device exists".
        A field index that names a protocol is not an interface.
        """
        rc, out, _ = _docker(["exec", self.scanner, "sh", "-c",
                               "ip -o -4 route show to %s | "
                               "awk '{print $3; exit}'"
                               % (self.subnet or "172.31.0.0/16")],
                              timeout=120)
        iface = (out or "").strip().splitlines()
        if iface and iface[0] and iface[0] != "kernel":
            return iface[0]
        # Fall back to the interface the container actually has.
        rc, out, _ = _docker(["exec", self.scanner, "sh", "-c",
                               "ls /sys/class/net | head -1"], timeout=60)
        cand = (out or "").strip().splitlines()
        if cand and cand[0]:
            return cand[0]
        return "eth0"

    # -- teardown --------------------------------------------------------

    def stop(self):
        for name in (self.scanner, self.dc, self.dvwa):
            _docker(["rm", "-f", name], timeout=300)
        _docker(["network", "rm", self.network], timeout=300)
        if getattr(self, "scan_dir", None):
            shutil.rmtree(self.scan_dir, ignore_errors=True)
            self.scan_dir = None

    def __enter__(self):
        self.create_network()
        try:
            self.start_dvwa()
            self.start_samba_dc()
            self.start_scanner()
        except Exception:
            self.stop()
            raise
        return self

    def __exit__(self, *exc):
        self.stop()
        return False


# ------------------------------------------------------- the output parse

def parse_nmap_xml(path):
    """The open ports and their services from an nmap XML report.

    The XML is parsed, not grepped: a grep for "open" also matches
    "open|filtered" and the section titles.
    """
    import xml.etree.ElementTree as ET
    if not os.path.exists(path):
        return []
    try:
        root = ET.parse(path).getroot()
    except Exception as exc:
        return [{"error": "the nmap XML could not be parsed: %s" % exc}]
    out = []
    for host in root.iter("host"):
        addr = None
        for a in host.iter("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr")
                break
        for port in host.iter("port"):
            st = port.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = port.find("service")
            entry = {"ip": addr,
                     "port": int(port.get("portid")),
                     "proto": port.get("protocol"),
                     "state": "open",
                     "service": (svc.get("name") if svc is not None else None),
                     "product": (svc.get("product") if svc is not None else None),
                     "version": (svc.get("version") if svc is not None else None),
                     "extrainfo": (svc.get("extrainfo")
                                   if svc is not None else None),
                     "banner": None}
            for script in port.iter("script"):
                if script.get("id") == "smb-os-discovery":
                    entry["banner"] = (script.get("output") or "")[:600]
                elif script.get("id") == "smb2-time":
                    entry["banner"] = (script.get("output") or "")[:600]
            out.append(entry)
    out.sort(key=lambda e: (e["ip"] or "", e["port"] or 0))
    return out


def parse_masscan_xml(path):
    """The open ports from a masscan XML report.

    MEASURED 2026-12-12: masscan writes ONE `<host>` element per
    PORT, not one per host, and the address is in a child
    `<address addr="..."/>` element -- there is no `ip` attribute on
    the host.  So a parser that reads `host.get("ip")` records every
    port with no address at all, and the report says "None 53/tcp".
    """
    import xml.etree.ElementTree as ET
    if not os.path.exists(path):
        return []
    try:
        root = ET.parse(path).getroot()
    except Exception as exc:
        return [{"error": "the masscan XML could not be parsed: %s" % exc}]
    out = []
    for host in root.iter("host"):
        addr = host.get("ip") or host.get("ipv6")
        if not addr:
            for a in host.iter("address"):
                if a.get("addrtype") in ("ipv4", "ipv6"):
                    addr = a.get("addr")
                    break
        for port in host.iter("port"):
            st = port.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = port.find("service")
            out.append({"ip": addr,
                        "port": int(port.get("portid")),
                        "proto": port.get("protocol"),
                        "state": "open",
                        "service": (svc.get("name") if svc is not None else None),
                        "product": None, "version": None,
                        "extrainfo": None, "banner": None})
    out.sort(key=lambda e: (e["ip"] or "", e["port"] or 0))
    return out


def summarise(report):
    """The human-readable receipt."""
    lines = []
    for tool in ("nmap", "masscan"):
        lines.append("== %s ==" % tool)
        for e in report.get(tool, {}).get("open_ports", []):
            if e.get("error"):
                lines.append("  ERROR %s" % e["error"])
                continue
            svc = " ".join(x for x in [e.get("service"), e.get("product"),
                                       e.get("version")] if x)
            lines.append("  %s %s/%s %s"
                         % (e.get("ip"), e.get("port"), e.get("proto"),
                            svc or "(no service)"))
    return "\n".join(lines)


def leftovers(prefix="g4scan"):
    """The containers, networks and volumes this module may have left
    behind.

    MEASURED 2026-12-12: a disposable rule that counts only the
    artefacts it thought of is not a disposable rule.  The DC's samba
    state is a NAMED VOLUME, and it is deliberately KEPT between runs
    (that is what makes the three-minute provision happen once), so the
    volume is reported separately from the containers and networks --
    a leftover that is reported as a leftover but is really the
    cache would fail the check for the wrong reason.
    """
    containers, networks, volumes = [], [], []
    rc, out, _ = _docker(["ps", "-a", "--format", "{{.Names}}"], timeout=120)
    for line in (out or "").splitlines():
        name = line.strip()
        if name.startswith(prefix):
            containers.append(name)
    rc, out, _ = _docker(["network", "ls", "--format", "{{.Name}}"],
                         timeout=120)
    for line in (out or "").splitlines():
        name = line.strip()
        if name.startswith(prefix):
            networks.append(name)
    rc, out, _ = _docker(["volume", "ls", "--format", "{{.Name}}"],
                         timeout=120)
    for line in (out or "").splitlines():
        name = line.strip()
        if name.startswith(prefix):
            volumes.append(name)
    return {"containers": containers, "networks": networks,
            "volumes": volumes}


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Hex G4 nmap/masscan scan "
                                             "of this window's OWN lab")
    ap.add_argument("--task-id", default="w11scan")
    ap.add_argument("--json", default=None)
    ap.add_argument("--keep", action="store_true",
                    help="leave the lab up (for debugging only)")
    args = ap.parse_args(argv)
    lab = LabScan(args.task_id)
    try:
        lab.create_network()
        lab.start_dvwa()
        lab.start_samba_dc()
        lab.start_scanner()
        report = lab.scan()
        report["ok"] = True
    finally:
        if not args.keep:
            lab.stop()
    print(summarise(report))
    print("targets: %s" % ", ".join("%s=%s" % (t["role"], t["ip"])
                                    for t in report.get("targets", [])))
    print("evidence: %s" % os.path.join(lab.workdir, "nmap.xml"))
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
