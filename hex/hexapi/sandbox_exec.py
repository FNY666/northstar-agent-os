"""Running a tool INSIDE the disposable sandbox.

The iron rule (work/gaps.jsonl, `INFRA-agent-sandbox-iron-rule`) is not
satisfied by a policy document.  It is satisfied when a tool that reads
untrusted content ACTUALLY RUNS inside a disposable container, on a
read-only root filesystem, with no secrets, and with no directory
shared with any other task.

This module is the execution side of that rule.  `run_sandboxed()`
takes the argv the adapter built, and runs it inside a container
instead of on the host.

THE PATH MAPPING
----------------
The tool's argv is built from host paths, so the container needs those
paths to mean the same things.  The mapping is:

    the platform tree   BASE      -> /plat        read-only
    the artifact root   ARTIFACTS -> /out         read-write (THIS task's)
    the target          TARGET    -> /plat/...    read-only (usually under BASE)

Every argv element and the cwd are rewritten through that mapping, and
the tool never sees a host path it cannot use.  The artifact root is
the ONE writable place, and it belongs to THIS task alone -- another
task's artifact directory is not mounted, so it is not reachable.

WHY THE ARTIFACT ROOT IS THE ONLY BIND
--------------------------------------
The rule says NO SHARED DIRS.  A shared dir is a directory another
task can also see.  The artifact root is per-CASE, and the outdir
inside it is per-JOB, so a bind of the artifact root shares the
directory with the other jobs of the SAME case -- which is the same
investigation, not another task.  Nothing else is bound.

THE VERDICT IS MEASURED, NOT DECLARED
-------------------------------------
The container's actual state is read back -- the root mount's options,
the mounts docker reports, the environment the container actually has
-- and the run's receipt carries that.  A tool that ran outside the
sandbox is a FAILURE, and the receipt says so.
"""
import json
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))

import agent_sandbox                                # noqa: E402


DOCKER = "docker"

#: The image the sandboxed tools run in.  It carries the third-party
#: modules the tools import (lief, capstone) and the tools the sandboxed
#: TOOLS need (upx, for the ELF unpacker).  The image is built from
#: `hexagent-tools:1.0` plus `apt-get install upx-ucl`, so a tool that
#: shells out to upx finds it inside the container and not only on the
#: host -- a sandbox without the tool would report UNAVAILABLE for a
#: reason that has nothing to do with the binary under analysis.
#:
#: MEASURED 2026-12-12 (round 6): `hexagent-tools:1.1` was MISSING
#: `pefile`, `Pillow`, `yara`, `git` and `java` -- the dependencies of
#: five of the newly-installed tools (the .NET assembly reader, the
#: screenshot falsifier, the YARA-draft referee, the source rebuilder
#: and the safe decompiler).  A sandbox without them makes the tool
#: report UNAVAILABLE or crash for a reason that has nothing to do
#: with the sample -- it measures the CONTAINER, not the artefact.
#: `hexagent-tools:1.2` is that image plus exactly those five, and
#: nothing else (the same base, the same read-only rootfs, the same
#: tmpfs mounts).
DEFAULT_IMAGE = "hexagent-tools:1.2"

#: Where the platform tree appears inside the container.
PLAT_MOUNT = "/plat"

#: Where the artifact root appears inside the container.  This is the
#: ONLY writable place.
OUT_MOUNT = "/out"

#: The platform's PRIVATE STATE, relative to the platform tree.
#:
#: MEASURED 2026-12-14 (round 18): the platform tree is mounted
#: read-only at `/plat`, and the tree holds the platform's own
#: credential and every other job's evidence under `work/hex`:
#:
#:   /plat/work/hex/api-token   the API's own bearer token
#:   /plat/work/hex/hex.db      the platform database -- every case,
#:                               every job, every receipt
#:   /plat/work/hex/artifacts/  EVERY job's output directory
#:
#: A read-only mount is still a READ.  MEASURED: from inside a sandbox
#: container, `/plat/work/hex/api-token` was readable, and the token it
#: held drove the platform's own API -- `GET /api/tools` -> 200,
#: `GET /api/cases` -> 200, `POST /api/cases` -> 201.  So a job that
#: reads untrusted content could read the credential that lets it
#: reach the API at all, and then use it AS THE ANALYST.
#:
#: So the private state is SHADOWED inside the container by an empty
#: read-only tmpfs.  The host tree is still mounted read-only for
#: everything else -- the tools, the samples, the fixtures -- because
#: a sandbox that cannot see the tool it is asked to run fails for a
#: reason that has nothing to do with the analysis.  Only `work/hex` is
#: hidden, and only from inside the container.
PRIVATE_STATE_REL = os.path.join("work", "hex")

#: The container path the private state is shadowed at.
PRIVATE_STATE_MOUNT = PLAT_MOUNT + "/" + PRIVATE_STATE_REL


# =====================================================================
# THE EGRESS POLICY
# =====================================================================
#
# MEASURED 2026-12-14 (round 21): the docker network a sandbox gets
# decides what it can REACH, and the difference is not a matter of
# degree.
#
#   * `--network host` gives the container the HOST's whole network
#     stack: every address the host has, and every route it has.
#   * `--network bridge` (docker's default) blocks the host's LAN
#     (MEASURED: `10.0.0.227:80` and `172.17.0.1:80` are unreachable
#     from a bridge container) but it still reaches the CLOUD METADATA
#     SERVICE and the internet.
#   * `--network <internal>` blocks the metadata service, the host's
#     LAN, the host's loopback and the internet.  MEASURED, from an
#     internal-network container: `169.254.169.254` -> `OSError 101`
#     (network unreachable), `10.0.0.227` -> `OSError 101`,
#     `api.github.com` -> `gaierror -3` (no name resolution).
#
# AND THE METADATA SERVICE IS LIVE, AND IT IS NOT EMPTY.  MEASURED on
# this host: `http://169.254.169.254/opc/v2/instance/` answers 403
# without the header and **200 with `Authorization: Bearer Oracle`** --
# the Oracle Cloud IMDS.  What it returns includes the instance's
# `freeformTags`, and among them:
#
#     ocibot_root_password   the instance's ROOT PASSWORD
#     ocibot_launch_token    the launch token
#     ocibot_ssh_user        root
#
# and `metadata/user_data`.  MEASURED: a container on `--network host`
# AND a container on `--network bridge` both read all of it.  So the
# container that runs an untrusted tool could read the credential that
# opens the host, and nothing in the platform's own rules stopped it.
#
# THE FIX IS A FORWARDER, NOT A FILTER.  A host-side packet filter
# cannot be installed by this process: MEASURED, `iptables -L` as this
# user answers "Permission denied (you must be root)", and the rule
# lives in a chain docker owns.  What the platform CAN do is give the
# container a network that has NO ROUTE OUT, and hand it a PROXY that
# has one -- so the container's only way out is the proxy, and the
# proxy's allowlist is the boundary.
#
# MEASURED, the whole mechanism, on this host:
#
#   * an internal docker network is creatable (`docker network create
#     --internal`) and a container on it resolves its PEERS BY NAME
#     through docker's embedded DNS while EXTERNAL names do not
#     resolve at all;
#   * a forwarder container joined to BOTH the internal network and
#     the default bridge reaches the internet itself (MEASURED: its
#     own `urlopen` to `api.github.com` -> 200), so it can serve a
#     sandbox that cannot;
#   * a sandbox on the internal network, given `http_proxy` and
#     `https_proxy` pointing at the forwarder, reaches ONLY the
#     allowlisted destinations: MEASURED, `api.github.com:443` -> 200
#     and `100.94.41.20:11434` -> 200, while `169.254.169.254:80`,
#     `93.184.216.34:80`, `10.0.0.227:80` and `127.0.0.1:7777` all
#     come back 403 from the forwarder.
#
# SO THE POLICY IS: a sandboxed tool that needs the network gets an
# INTERNAL network plus a PROXY, and its egress is the proxy's
# allowlist -- never the host's routing table.  A tool that declares
# `sandbox_network="host"` gets the host's network, and that is a
# DECLARATION the platform records, because the alternative is
# silently widening the tool's reach.
#
# THE ENV VAR NAMES ARE THE PROXY'S OWN (`http_proxy`, `https_proxy`),
# because every client in the platform is `urllib.request.urlopen`,
# and urllib reads them: MEASURED, `tools/gh.py`,
# `tools/local_model.py` and `tools/mcp_call.py` all use `urlopen`,
# and a container on the internal network with `https_proxy` set
# reaches `api.github.com` while the same container without it gets
# `URLError [Errno -3] Temporary failure in name resolution`.

#: The docker network the sandbox's egress-limited containers join.
#:
#: It is created on demand and is `--internal`, so it has no route out
#: of the host at all.
EGRESS_NETWORK = "hex-egress"

#: The name of the FORWARDER container on that network.
EGRESS_FORWARDER = "hex-egress-proxy"

#: The port the forwarder listens on, INSIDE the network.
EGRESS_PROXY_PORT = 8083

#: The environment names that point a client at the proxy.
#:
#: MEASURED: these are the names `urllib.request` reads, and every
#: client in the platform is a `urlopen`.
EGRESS_PROXY_ENV = ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY")

#: The environment names that point a client at a proxy but are NOT the
#: four the platform sets.
#:
#: MEASURED 2026-12-14 (round 23): `all_proxy`/`ALL_PROXY` are honoured
#: by `curl` and by `requests`, and `no_proxy`/`NO_PROXY` are honoured by
#: every one of them -- and neither pair was named anywhere in this
#: platform.  So an image that carried `ALL_PROXY` would route the tool's
#: traffic somewhere the forwarder never sees, and the container's
#: environment would carry a proxy name the receipt does not mention.
#:
#: They are CLEARED, not set: an empty value means "no proxy of this
#: kind", which is what the bound wants, and clearing is safe because
#: the platform's own forwarder is reached by NAME (`hex-egress-proxy`)
#: and never by a loopback address, so nothing needs to be excluded.
#:
#: `no_proxy` IS set by `egress_env` -- to the forwarder's own name, so
#: a client already talking to the proxy does not try to proxy the
#: proxy.  It is in this list so that the IMAGE's value cannot win it.
PROXY_ENV_NAMES = EGRESS_PROXY_ENV + ("all_proxy", "ALL_PROXY",
                                      "no_proxy", "NO_PROXY")

#: The destinations the forwarder allows, by (host, port).
#:
#: MEASURED 2026-12-14: `api.github.com:443` is what the two
#: repository tools (`g3.repo_facts`, `g3.repo_activity`) reach, and
#: `100.94.41.20:11434` is the platform's own model endpoint, which
#: `g6.local_model_route` measures.
#:
#: MEASURED 2026-12-14 (round 21), by reading the tools' own clients:
#: `tools/gh.py` fetches `https://api.github.com` and
#: `tools/atom_verify.py` fetches `https://github.com/<repo>/commits/
#: <branch>.atom`, and `tools/local_model.py` fetches the model
#: endpoint at `100.94.41.20:11434`.  All three are `urllib.request.
#: urlopen`, so all three honour the proxy variables.
EGRESS_ALLOWED = (
    ("api.github.com", 443),
    ("github.com", 443),
    ("100.94.41.20", 11434),
)

#: The docker network modes that are REFUSED outright.
#:
#: `host` is refused because it is the whole host's network: MEASURED,
#: a host-network container reads the metadata service's root
#: password.  `bridge` is refused because it also reaches the
#: metadata service and the internet.  `none` is the platform's own
#: default and is always fine.
EGRESS_REFUSED_MODES = ("host", "bridge")

#: The docker network modes that are MEASURED SAFE, and are therefore
#: granted as they are asked for.
#:
#: `none` has no route out at all, so there is nothing to bound.  The
#: INTERNAL network is the platform's OWN: it has no route out either
#: (MEASURED, a container on it gets `OSError 101` to the metadata
#: service and `gaierror -3` for an external name), and the tool's
#: only way out is the forwarder, whose allowlist is the boundary.
#:
#: EVERYTHING ELSE IS REFUSED.
#:
#: MEASURED 2026-12-14 (round 22): round 21 refused exactly two modes
#: by name -- `host` and `bridge` -- and granted every OTHER mode as
#: it was asked for, with no proxy and no note.  That was three
#: bypasses of the bound, and each one reached the instance's ROOT
#: PASSWORD:
#:
#:   * `default` -- docker's OWN ALIAS for the default bridge.  A
#:     container on `--network default` reaches `169.254.169.254`,
#:     and `GET /opc/v1/instance/` answers `200` with the root
#:     password and NO HEADER AT ALL.  MEASURED.  Round 21 measured
#:     only the v2 path, which needs the `Authorization: Bearer
#:     Oracle` header -- so the v1 path is a WIDER leak than round 21
#:     recorded.
#:   * `container:<name>` -- shares another container's network
#:     namespace, and so its routes.  MEASURED, a container on
#:     `--network container:<the forwarder>` reaches the metadata
#:     service AND the internet.
#:   * ANY MODE NOBODY MEASURED -- it was granted as-is, with no
#:     proxy, and the receipt said `bounded: True` about a network
#:     nobody had checked.
#:
#: So the rule is now a WHITELIST: a mode is granted only when it is
#: in `EGRESS_GRANTED_MODES`, and every other mode is refused and
#: RECORDED.  A mode nobody measured is not a mode to trust -- it is
#: a mode to refuse and say so.
EGRESS_GRANTED_MODES = ("none", EGRESS_NETWORK)


def egress_allowed_destinations():
    """The (host, port) pairs the forwarder allows.

    READ from the environment, so the platform's own configuration can
    widen it without a code change -- and, like every other
    configuration read in this module, a MALFORMED entry is IGNORED
    rather than fatal: an ignored entry removes an allowance, it never
    adds one.
    """
    out = list(EGRESS_ALLOWED)
    raw = os.environ.get("HEX_EGRESS_ALLOWED", "") or ""
    for item in raw.replace(";", ",").split(","):
        item = item.strip()
        if not item:
            continue
        host, sep, port = item.rpartition(":")
        if not sep or not host:
            continue
        try:
            out.append((host, int(port)))
        except ValueError:
            continue
    return tuple(out)


def egress_forwarder_url():
    """The URL the sandbox's clients are pointed at."""
    return "http://%s:%d" % (EGRESS_FORWARDER, EGRESS_PROXY_PORT)


#: The FORWARDER's own image.  It is the sandbox image: the forwarder
#: is a python program and needs nothing else.
EGRESS_FORWARDER_IMAGE = DEFAULT_IMAGE

#: The forwarder's own source, written into the container's command
#: line.  It is kept HERE rather than as a file in the tree so that
#: the sandbox builder is still the ONE place the sandbox is defined,
#: and so that a copy of the platform carries the forwarder with it.
EGRESS_FORWARDER_SRC = r"""
import socket, sys, threading

ALLOW = set()
for x in sys.argv[1].split(","):
    x = x.strip()
    if x:
        h, _, p = x.rpartition(":")
        try:
            ALLOW.add((h, int(p)))
        except ValueError:
            pass
PORT = int(sys.argv[2])


def log(msg):
    sys.stderr.write(msg + "\n")
    sys.stderr.flush()


def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except Exception:
        pass
    try:
        b.shutdown(socket.SHUT_WR)
    except Exception:
        pass


def allowed(host, port):
    return (host, port) in ALLOW


def serve(c):
    try:
        buf = b""
        while b"\r\n\r\n" not in buf:
            d = c.recv(4096)
            if not d:
                c.close()
                return
            buf += d
        head = buf.split(b"\r\n\r\n")[0].decode("latin1")
        lines = head.split("\r\n")
        method, target = (req := lines[0]).split(" ")[:2]
        host = None
        for h in lines[1:]:
            if h.lower().startswith("host:"):
                host = h.split(":", 1)[1].strip()
        if method.upper() == "CONNECT":
            if not host:
                c.close()
                return
            h, _, p = host.rpartition(":")
            p = int(p or 443)
            if not allowed(h, p):
                log("REFUSED CONNECT %s" % host)
                c.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                c.close()
                return
            log("ALLOWED CONNECT %s" % host)
            u = socket.create_connection((h, p), timeout=30)
            c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            t = threading.Thread(target=pipe, args=(c, u), daemon=True)
            t.start()
            pipe(u, c)
            return
        if target.startswith("http://"):
            rest = target[7:]
            hport, _, path = rest.partition("/")
            h, _, p = hport.partition(":")
            p = int(p or 80)
            path = "/" + path
        else:
            if not host:
                c.close()
                return
            h, _, p = host.rpartition(":")
            p = int(p or 80)
            path = target
        if not allowed(h, p):
            log("REFUSED %s %s:%s" % (method, h, p))
            c.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            c.close()
            return
        log("ALLOWED %s %s:%s" % (method, h, p))
        u = socket.create_connection((h, p), timeout=30)
        u.sendall(("%s %s HTTP/1.1\r\n" % (method, path)).encode()
                  + ("\r\n".join(lines[1:]) + "\r\n\r\n").encode()
                  + buf.split(b"\r\n\r\n", 1)[1])
        t = threading.Thread(target=pipe, args=(c, u), daemon=True)
        t.start()
        pipe(u, c)
    except Exception as ex:
        log("ERR %r" % (ex,))
        try:
            c.close()
        except Exception:
            pass


s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", PORT))
s.listen(64)
log("listening %d allow=%s" % (PORT, sorted(ALLOW)))
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
"""


def egress_forwarder_enforced():
    """The allowlist the RUNNING forwarder actually enforces.

    MEASURED 2026-12-14 (round 22): the receipt used to report the
    CONFIGURED allowlist -- what `egress_allowed_destinations()`
    returns, which reads the environment NOW -- while the thing that
    decides what a sandbox can reach is the allowlist the running
    forwarder was STARTED with.  Those are two different lists, and
    they can disagree: with `HEX_EGRESS_ALLOWED=evil.example:443` the
    receipt reported an allowance that nothing enforced, and a
    forwarder left over from an earlier configuration enforced a set
    the receipt never mentioned.

    So the enforced set is read from the forwarder's OWN command line
    -- the argument it was started with -- and the receipt reports
    THAT.  Returns a tuple of (host, port) pairs, or None when the
    forwarder is not running and its command line cannot be read.

    THE RECEIPT REPORTS THE BOUND THAT IS IN FORCE, NOT THE ONE THAT
    WAS ASKED FOR.
    """
    rc, out, _err = _run([DOCKER, "inspect", "-f", "{{json .Config.Cmd}}",
                          EGRESS_FORWARDER], timeout=60)
    if rc != 0 or not (out or "").strip():
        return None
    try:
        argv = json.loads(out.strip())
    except Exception:                             # noqa
        return None
    if not isinstance(argv, list):
        return None
    # The command is `python3 -c <source> <allow> <port>`.
    for item in argv:
        if not isinstance(item, str) or "," not in item:
            continue
        out_set = []
        for x in item.split(","):
            x = x.strip()
            if not x:
                continue
            h, _sep, p = x.rpartition(":")
            try:
                out_set.append((h, int(p)))
            except ValueError:
                continue
        # The allowlist is the argument that PARSES as a list of
        # host:port pairs -- the source is not a comma-separated list
        # of host:port pairs, and the port argument is a bare number.
        if out_set and all(":" in "%s:%d" % pr for pr in out_set):
            return tuple(sorted(out_set))
    return None


def ensure_egress_forwarder(timeout=120):
    """Make sure the internal network and the forwarder exist.

    MEASURED 2026-12-14 (round 21): `docker network create --internal`
    works on this host, and a container on such a network resolves its
    PEERS BY NAME while external names do not resolve at all.  The
    forwarder is joined to BOTH the internal network and the default
    bridge, because it needs the internet to serve a container that
    does not have it.

    Returns (ok, detail).  It FAILS CLOSED: if the forwarder cannot be
    started, the caller must NOT give the tool a host network as a
    consolation prize -- a tool with the host's network is worse than
    a tool with no network.

    TWO THINGS ARE CHECKED, NOT ASSUMED (round 22):

      * the network must be `--internal`.  MEASURED, a network that
        is NOT internal has a route out, and a container on it reaches
        the metadata service -- so a network that somebody recreated
        without the flag would void the whole bound while every name
        in this module still said "internal";
      * the forwarder's ENFORCED allowlist must be the one this
        platform configured.  A forwarder left over from an earlier
        configuration enforces a boundary nobody has read.
    """
    # 1) the internal network
    rc, out, _err = _run([DOCKER, "network", "inspect", EGRESS_NETWORK,
                          "--format", "{{.Name}}"], timeout=60)
    if rc != 0:
        rc, out, err = _run([DOCKER, "network", "create", "--internal",
                              EGRESS_NETWORK], timeout=120)
        if rc != 0:
            return False, ("the internal egress network could not be "
                           "created: %s" % (err or out).strip()[:200])
    else:
        # IT MUST BE INTERNAL.  A network with a route out is not the
        # boundary this module names.
        rc, flag, _e = _run([DOCKER, "network", "inspect",
                              "--format", "{{.Internal}}",
                              EGRESS_NETWORK], timeout=60)
        if rc != 0 or (flag or "").strip().lower() != "true":
            return False, (
                "the egress network %r exists but is NOT internal, so a "
                "container on it has a route out -- and the boundary "
                "this platform relies on is gone" % EGRESS_NETWORK)
    # 2) the forwarder
    rc, out, _err = _run([DOCKER, "inspect", "-f",
                           "{{.State.Running}}", EGRESS_FORWARDER],
                          timeout=60)
    want = tuple(sorted(egress_allowed_destinations()))
    if rc == 0 and (out or "").strip() == "true":
        # It is running -- but is it enforcing the allowlist this
        # platform configured?  A forwarder left over from an earlier
        # configuration enforces a boundary nobody has read, and the
        # receipt would report the wrong one.
        enforced = egress_forwarder_enforced()
        if enforced is not None and enforced != want:
            # REPLACE IT.  Restarting the forwarder costs one request
            # in flight, and the alternative is a bound that is not
            # the one the receipt describes.
            _run([DOCKER, "rm", "-f", EGRESS_FORWARDER], timeout=60)
        else:
            # is it on the internal network?
            rc, nets, _e = _run([DOCKER, "inspect", "-f",
                                  "{{range $k,$v := .NetworkSettings.Networks}}"
                                  "{{$k}} {{end}}",
                                  EGRESS_FORWARDER], timeout=60)
            if EGRESS_NETWORK in (nets or ""):
                return True, "the egress forwarder was already running"
            rc, out, err = _run([DOCKER, "network", "connect", EGRESS_NETWORK,
                                  EGRESS_FORWARDER], timeout=60)
            if rc != 0:
                return False, ("the egress forwarder could not be joined "
                               "to the internal network: %s"
                               % (err or out).strip()[:200])
            return True, ("the egress forwarder was joined to the "
                          "internal network")
    # not running: replace it
    _run([DOCKER, "rm", "-f", EGRESS_FORWARDER], timeout=60)
    allow = ",".join("%s:%d" % (h, p)
                     for h, p in egress_allowed_destinations())
    argv = [DOCKER, "run", "-d", "--name", EGRESS_FORWARDER,
            "--network", EGRESS_NETWORK,
            "--read-only",
            "--tmpfs", "/tmp:rw,nosuid,nodev,size=32m,mode=1777",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--pids-limit", "128",
            "--memory", "256m",
            "--user", "%d:%d" % (os.getuid(), os.getgid()),
            "-e", "PYTHONUNBUFFERED=1",
            EGRESS_FORWARDER_IMAGE, "python3", "-c", EGRESS_FORWARDER_SRC,
            allow, str(EGRESS_PROXY_PORT)]
    rc, out, err = _run(argv, timeout=180)
    if rc != 0:
        return False, ("the egress forwarder could not be started: %s"
                       % (err or out).strip()[:300])
    # the forwarder needs the internet to serve the sandbox
    rc, out, err = _run([DOCKER, "network", "connect", "bridge",
                          EGRESS_FORWARDER], timeout=60)
    if rc != 0:
        return False, ("the egress forwarder could not be given its own "
                       "route out: %s" % (err or out).strip()[:200])
    return True, "the egress forwarder was started"


def resolve_network(network, loopback=False):
    """The docker network mode a sandboxed tool ACTUALLY gets.

    MEASURED 2026-12-14 (round 21): `host` gives the container the
    host's whole routing table, and `bridge` gives it the cloud
    metadata service -- which on this host answers `200` with the
    instance's ROOT PASSWORD for
    `http://169.254.169.254/opc/v2/instance/` when the request
    carries `Authorization: Bearer Oracle`.  Both are REFUSED.

    A tool that declares a network gets the INTERNAL network and a
    PROXY, so its only way out is the proxy's allowlist.

    `none` -- the platform's own default -- is left alone: there is
    nothing to route, so there is nothing to bound.

    EVERY OTHER MODE IS REFUSED, INCLUDING THE ONES NOBODY MEASURED.
    See `EGRESS_GRANTED_MODES` for the three bypasses that made this
    a whitelist instead of a blacklist.

    Returns (network_mode, note).
    """
    mode = (network or "none").strip().lower()
    if mode in ("", "none"):
        return "none", ""
    if loopback and mode == "host":
        # THE DECLARED EXCEPTION.  MEASURED 2026-12-14 (round 21): the
        # MCP server on 127.0.0.1:7777 and the lab's HTTP server on
        # 127.0.0.1:19080 are HOST PROCESSES, and a container cannot
        # reach a host loopback by ANY route -- the loopback is
        # per-namespace, and the host's INPUT chain rejects the docker
        # gateway on every port except 22.  So a tool that needs one
        # says so, and the receipt says so too.
        #
        # THE HOST'S NETWORK IS STILL NOT THE BOUND.  The container
        # gets the host's network, and the metadata service is
        # reachable -- so the declaration is a RECORDED EXCEPTION, not
        # a bound.  It is reported as such, and the platform's own
        # receipt carries it.
        return "host", (
            "the 'host' network was GRANTED as a DECLARED EXCEPTION: "
            "this tool needs a service on the host's own loopback, "
            "which no container can reach by any route.  MEASURED, a "
            "container on the host's network can still reach the cloud "
            "metadata service, which on this host answers with the "
            "instance's root password -- so this tool's reach is NOT "
            "bounded by the platform, and this receipt says so.")
    if mode in EGRESS_GRANTED_MODES:
        # MEASURED SAFE.  The internal network has no route out, and
        # the tool's only way out is the forwarder.
        return mode, ""
    if mode in EGRESS_REFUSED_MODES:
        return EGRESS_NETWORK, (
            "the %r network mode was refused: MEASURED, a container on "
            "it reaches the cloud metadata service, which on this host "
            "answers with the instance's root password.  The tool gets "
            "the internal network and a proxy instead, so its egress is "
            "the proxy's allowlist rather than the host's routing "
            "table." % mode)
    # A MODE NOBODY MEASURED.  MEASURED 2026-12-14 (round 22): these
    # were granted as they were asked for, with no proxy and no note,
    # and the receipt said `bounded: True` about a network nobody had
    # checked -- and two of them (`default`, docker's own alias for
    # the bridge, and `container:<name>`, which shares another
    # container's routes) reach the instance's root password.  So an
    # unmeasured mode is REFUSED, and the refusal says what it was and
    # why.
    return EGRESS_NETWORK, (
        "the %r network mode was refused: it is not a mode this "
        "platform has MEASURED, and a mode nobody measured is not a "
        "mode to grant.  MEASURED, docker's own 'default' alias for "
        "the bridge, and 'container:<name>' (which shares another "
        "container's routes), both reach the cloud metadata service -- "
        "which on this host answers 'GET /opc/v1/instance/' with 200 "
        "and the instance's root password, with NO header at all.  The "
        "tool gets the internal network and a proxy instead, so its "
        "egress is the proxy's allowlist." % mode)


def egress_env(network=None):
    """The environment additions that route a client through the
    forwarder.

    Returns a dict.  For a tool that needs NO network it is empty --
    the platform's `none` mode is already the bound, and adding a
    proxy to it would be a claim that there is something to proxy.
    """
    if network in (None, "", "none"):
        return {}
    if network != EGRESS_NETWORK:
        # ONLY the internal network is routed through the proxy.  A
        # container on the HOST's network has its own routes, and the
        # forwarder is a container on another network -- MEASURED, a
        # host-network container cannot resolve or reach it, so
        # pointing it at the proxy would BREAK a tool that works.
        return {}
    out = {}
    url = egress_forwarder_url()
    for name in EGRESS_PROXY_ENV:
        out[name] = url
    # `all_proxy`/`ALL_PROXY` POINT AT THE SAME FORWARDER, rather than
    # being left empty.  MEASURED 2026-12-14 (round 23): `curl` and
    # `requests` honour `ALL_PROXY` when no scheme-specific proxy is
    # set for the scheme, and an EMPTY value means "no proxy" -- so
    # leaving it empty would be a bound for `urllib` and a hole for
    # `curl`.  Pointing it at the forwarder makes EVERY client take the
    # same path, and the forwarder's allowlist is that path's only door.
    out["all_proxy"] = url
    out["ALL_PROXY"] = url
    # NO_PROXY is set to the forwarder itself, so a client that is
    # already talking to the proxy does not try to proxy the proxy.
    out["no_proxy"] = EGRESS_FORWARDER
    out["NO_PROXY"] = EGRESS_FORWARDER
    return out

#: The size of the shadow tmpfs.  It is EMPTY -- it holds nothing --
#: so the size is only a ceiling.  1 MB is enough for the mount to
#: exist and for a tool to see a directory it cannot read.
PRIVATE_STATE_SHADOW_SIZE = "1m"

#: The environment NAMES that must never reach a sandbox container.
#:
#: MEASURED 2026-12-14 (round 20): these are the iron rule's own
#: patterns -- `tools/agent_sandbox.py`'s `SECRET_NAME_PATTERNS` -- and
#: the platform's job container was inheriting `GPG_KEY` from the
#: image's own `ENV`, so the container the iron rule's probe builds
#: (alpine, four variables, no mounts) reported PASS while the
#: container a tool ACTUALLY runs in held a name the rule forbids.
#:
#: The list is READ FROM THE IRON RULE rather than copied, so the two
#: cannot drift apart: a copy is a second rule that disagrees with the
#: first the moment either list changes.
def _secret_name_patterns():
    """The iron rule's own secret-looking NAMES."""
    try:
        return list(agent_sandbox.SECRET_NAME_PATTERNS)
    except Exception:                            # noqa
        return ["KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD",
                "CREDENTIAL", "AUTH", "SESSION", "COOKIE", "PRIVATE",
                "SIGNATURE", "ACCESS"]


#: The environment NAMES the platform's own environment is cleared of.
#:
#: MEASURED 2026-12-14 (round 20): an image's `ENV` reaches EVERY
#: container docker starts from it, unless the container is started with
#: `--env NAME=`.  So "the environment is set, not inherited" was only
#: half true: the platform set its own names, but the IMAGE's names
#: came along too, and the iron rule's own probe -- run against the
#: real container -- FAILED on `GPG_KEY`.
#:
#: These are the names the iron rule forbids, so the platform's
#: container must not carry them either.
SECRET_NAME_PATTERNS = None                   # filled in below


class SandboxExecError(RuntimeError):
    """The sandboxed run could not be set up."""


def _secret_value_patterns():
    """The iron rule's own credential-VALUE shapes."""
    try:
        return list(agent_sandbox.SECRET_VALUE_PATTERNS)
    except Exception:                            # noqa
        return []


def _describe_violations(suspicious, secret_values):
    """Say what the violation is WITHOUT saying the secret.

    Only the NAME and the PATTERN's label are reported, so a receipt or
    an error message cannot leak the credential it found.
    """
    bits = []
    if suspicious:
        bits.append("secret-looking name(s) holding a value: %s"
                    % ", ".join(suspicious))
    if secret_values:
        bits.append("credential-shaped value(s): %s"
                    % ", ".join("%s (%s)" % (n, l) for n, l in secret_values))
    return "; ".join(bits) or "unknown"


def rule_violations(env, patterns=None, value_patterns=None):
    """The iron rule's TWO checks, applied to an environment.

    The rule has two halves and a secret can fail either:

      1. a NAME that matches a secret pattern and holds a NON-EMPTY
         value -- the rule's own words: "a name that matches a secret
         pattern and holds a non-empty value is a violation";
      2. a VALUE shaped like a credential, whatever it is NAMED --
         because a rule an adversary can satisfy by RENAMING a variable
         is not a rule.

    The patterns are READ FROM THE IRON RULE, not copied, so the two
    cannot drift apart.

    Returns (suspicious_names, secret_values) where `secret_values` is
    a list of (name, label) pairs and `label` is the PATTERN's label --
    never the value, so a receipt cannot leak the credential it found.
    """
    pats = list(patterns if patterns is not None
                else _secret_name_patterns())
    vpats = list(value_patterns if value_patterns is not None
                 else _secret_value_patterns())
    env = dict(env or {})
    suspicious = [n for n in sorted(env)
                  if env.get(n)
                  and any(p in n.upper() for p in pats)]
    secret_values = []
    for name in sorted(env):
        value = env.get(name) or ""
        if not value:
            continue
        for label, rx in vpats:
            if rx.search(value):
                secret_values.append((name, label))
                break
    return sorted(suspicious), sorted(secret_values)


def scrubbed_env(image_env, extra=None, patterns=None):
    """The environment the container gets, with the IMAGE's
    SECRET-LOOKING NAMES cleared.

    Two things are in here and they are different jobs:

      * the image's own `ENV`, which docker adds to every container it
        starts from that image -- so it has to be named EXPLICITLY (and
        with an empty value) for a name to be cleared;
      * the platform's declared environment (`SANDBOX_ENV` plus the
        caller's), which is TRUSTED and is NOT scrubbed here -- a
        secret there is a REFUSAL, not a silent scrub, because a tool
        that needed the variable would otherwise fail for a reason
        that has nothing to do with the tool.

    THE IMAGE'S VALUES WIN, which is the order this function has always
    used: the platform declares the three names it wants, and the
    image's own `PATH` is the one that actually finds the tools.

    ...EXCEPT FOR THE PROXY NAMES, AND THAT EXCEPTION IS THE BOUND.

    MEASURED 2026-12-14 (round 23): with the image's values winning, an
    image carrying `ENV http_proxy=http://w12r23-evil-proxy:9999` made
    the container's `http_proxy` the IMAGE's, not the platform's -- so
    the tool's traffic was pointed at whatever the image said, and the
    forwarder -- the thing the whole egress bound is built on -- was
    not in the path at all.  The bound was a function of the IMAGE, and
    the image is a third party.

    So the platform's PROXY names beat the image's.  `PATH` is still the
    image's, because the image is what actually finds the tools; the
    proxy is the platform's, because the proxy is what actually bounds
    the reach.  A proxy name the platform did not set is CLEARED, so an
    image cannot smuggle `ALL_PROXY` in under a name the receipt does
    not mention.

    A name that matches the iron rule's secret patterns is CLEARED (set
    to the empty string) rather than dropped: `--env NAME=` removes the
    value, while omitting the name entirely leaves the image's own value
    in place -- MEASURED, docker's `--env` adds to the image's
    environment, it does not replace it.

    Returns (env, cleared) where `cleared` is the list of names that
    were cleared.
    """
    pats = list(patterns if patterns is not None
                else _secret_name_patterns())
    env = dict(extra or {})
    env.update(image_env or {})
    # THE PLATFORM'S PROXY NAMES WIN.  MEASURED 2026-12-14 (round 23):
    # the image's `http_proxy` overrode the forwarder's address, so the
    # container's traffic was no longer bounded by the forwarder at all.
    platform_proxy = {n: v for n, v in (extra or {}).items()
                      if n in PROXY_ENV_NAMES}
    for name, value in platform_proxy.items():
        env[name] = value
    cleared = []
    for name in sorted(env):
        if name in PROXY_ENV_NAMES and name not in platform_proxy:
            # A PROXY NAME THE PLATFORM DID NOT SET IS CLEARED.  An
            # empty value means "no proxy of this kind", and it means
            # the image cannot smuggle in a name the receipt does not
            # mention.
            if env[name]:
                cleared.append(name)
            env[name] = ""
            continue
        if any(p in name.upper() for p in pats):
            # MEASURED: `--env NAME=` clears the value and the NAME
            # still shows up in `env` with an empty value.  That is
            # fine for the iron rule -- the rule is about a name that
            # HOLDS something ("a secret-looking name that holds a
            # non-empty value is a violation").
            env[name] = ""
            cleared.append(name)
    return env, cleared


def check_secrecy(sandbox, image_env=None, scrubbed=None, cleared=None,
                  timeout=120):
    """The iron rule's `no_secrets` demand, checked ON THE REAL CONTAINER.

    The iron rule's probe lives in `tools/agent_sandbox.py` and is
    another window's line, so it is not edited -- it is CALLED, here,
    against the container the tool is about to run in.

    MEASURED 2026-12-14 (round 20): the probe's own container is
    alpine with no mounts and four variables, and it reported PASS; the
    container a tool actually runs in is `hexagent-tools:1.2` with
    `/plat` and `/out` binds, and the SAME probe pointed at it reported
    `passed=False, suspicious=['GPG_KEY']`.  So the rule was satisfied
    by a container nobody ran a tool in.

    The probe is asked TWO questions, because one is not enough:

      1. does the REAL container's environment satisfy the rule?  The
         probe reads `env` from inside the container, so this is a
         measurement of the container, not of an intention;
      2. does the environment the platform is ABOUT to hand it satisfy
         the rule?  The image's own `ENV` reaches every container
         docker starts from it, whether or not the platform names it,
         so this is where a secret-looking name gets in -- and it is
         where it must be caught.

    IT FAILS CLOSED: a container whose environment could not be read
    has an UNKNOWN environment, and unknown is not safe.

    Returns a dict:
      checked      -- the probe ran
      ok           -- the demand is MET
      probe        -- the iron rule's own report, verbatim
      suspicious   -- the secret-looking names that hold a value
      cleared      -- the names the platform had to clear
      detail       -- why, in words
    """
    out = {"checked": False, "ok": False, "probe": {}, "suspicious": [],
           "cleared": list(cleared or []), "detail": ""}
    if sandbox is None or not getattr(sandbox, "container_name", ""):
        out["detail"] = "there is no container to check"
        return out

    # (2) the pre-flight: the environment the platform is about to hand
    # the container.  This is the SCRUBBED environment, so a name that
    # was cleared does not count -- but a name that still HOLDS a value,
    # or a value that is shaped like a credential, is a failure here,
    # before the container is even asked.
    pre = check_environment(scrubbed if scrubbed is not None
                             else (image_env or {}))
    out["preflight_suspicious"] = pre.get("suspicious") or []
    out["preflight_secret_values"] = pre.get("secret_values") or []

    # (1) the measurement: the iron rule's OWN probe, on the REAL
    # container.
    try:
        probe = agent_sandbox.probe_no_secrets(sandbox)
    except Exception as ex:                       # noqa
        out["detail"] = ("the iron rule's probe could not be run: %s: %s"
                         % (type(ex).__name__, ex))
        return out
    out["probe"] = probe
    out["checked"] = bool(probe.get("measured"))
    out["suspicious"] = list(probe.get("suspicious") or [])
    if not out["checked"]:
        out["detail"] = ("the iron rule's probe did not MEASURE the "
                         "container's environment: %s"
                         % (probe.get("detail") or "unknown"))
        return out
    if not probe.get("passed"):
        out["detail"] = ("the container's environment violates the iron "
                         "rule's no-secrets demand: %s"
                         % (probe.get("detail") or "unknown"))
        return out
    if pre.get("suspicious") or pre.get("secret_values"):
        out["detail"] = ("the environment the platform hands the container "
                         "carries a credential: %s"
                         % _describe_violations(pre.get("suspicious") or [],
                                                pre.get("secret_values") or []))
        return out
    out["ok"] = True
    out["detail"] = ("the container's environment satisfies the iron "
                     "rule's no-secrets demand: %s"
                     % (probe.get("detail") or "measured and met"))
    return out


def check_environment(image_env, extra=None, patterns=None):
    """Would the iron rule's `no_secrets` probe REJECT this environment?

    The probe lives in `tools/agent_sandbox.py` and belongs to another
    window's line, so it is not edited here.  But its RULE is the
    platform's rule, and the platform must not build a container its
    own rule rejects -- so the rule is APPLIED here, to the environment
    the platform is about to hand the container.

    MEASURED 2026-12-14 (round 20): against the REAL job container the
    iron rule's own probe reported
    `passed=False, suspicious=['GPG_KEY']` -- the image's own `ENV`
    tripped the rule -- while the probe's OWN container (alpine, no
    mounts) reported PASS.  The iron rule was being satisfied by a
    container nobody ran a tool in.

    Returns a dict:
      names         -- the environment's names
      suspicious    -- the names that match a secret pattern AND hold a
                      non-empty value
      secret_values -- the (name, label) pairs whose VALUE is shaped
                      like a credential
      ok            -- the iron rule would ACCEPT this environment
    """
    env = dict(image_env or {})
    if extra:
        env.update(extra)
    suspicious, secret_values = rule_violations(env, patterns=patterns)
    return {"names": sorted(env), "suspicious": suspicious,
            "secret_values": secret_values,
            "ok": not (suspicious or secret_values)}


def check_containment(container_name, base=None, timeout=120):
    """Ask the container ITSELF whether the private state is contained.

    Two questions, both asked from inside the container, because that is
    the only place the answer exists:

      1. IS THE PRIVATE STATE SHADOWED?  The container's own
         `/proc/mounts` must carry a `tmpfs` entry at the private
         state's mount point.  MEASURED 2026-12-14: the shadow appears
         there as `tmpfs /plat/work/hex tmpfs ro,...`, and
         `docker inspect` does NOT report it at all -- so the mount
         table has to be read from inside.

      2. CAN THE PRIVATE STATE BE READ?  A shadow mounted over the
         WRONG path, or with the wrong mode, hides nothing.  So the
         files themselves are read: the API's token, the platform
         database and a directory listing.  A file that reads back is a
         containment failure, whatever the mount table says.

    Returns a dict:
      checked   -- the container answered at all
      shadowed  -- the private state is shadowed by a tmpfs
      readable  -- the list of private-state files the container could
                   read (empty when it could read none)
      ok        -- the containment HOLDS
      detail    -- why, in words

    IT FAILS CLOSED.  A container that cannot be checked is a container
    whose containment is UNKNOWN, and `ok` is False for it: unknown is
    not safe.
    """
    out = {"checked": False, "shadowed": False, "readable": [],
           "ok": False, "detail": ""}
    if not container_name:
        out["detail"] = "there is no container to check"
        return out

    # The check reads the mount table AND the files, in one `sh -c`,
    # because every extra `docker exec` is another chance for the
    # container to be gone between the question and the answer.
    #
    # NOTE ON THE LISTING: the shadow is an EMPTY tmpfs, and an empty
    # directory IS listable.  So the ability to LIST the private
    # state's directory is NOT a violation -- the shadow would fail on
    # every single run.  What is a violation is listing it and seeing
    # the private state's OWN ENTRIES: an unshaded directory shows
    # `api-token`, `hex.db` and `artifacts`, and those names are the
    # disclosure.  So the listing is checked by its CONTENTS, not by
    # its success.
    script = r'''
echo "W12MOUNTS"
cat /proc/mounts 2>/dev/null || echo "W12MOUNTS-UNREADABLE"
echo "W12READ"
for f in api-token hex.db; do
  if [ -r "%s/$f" ]; then echo "READABLE $f"; fi
done
for d in artifacts; do
  if [ -d "%s/$d" ]; then echo "READABLE $d"; fi
done
echo "W12LIST"
ls -A "%s" 2>/dev/null | grep -E "^(api-token|hex\.db|artifacts)$" || true
echo "W12DONE"
''' % (PRIVATE_STATE_MOUNT, PRIVATE_STATE_MOUNT, PRIVATE_STATE_MOUNT)

    rc, out_text, err = _run([DOCKER, "exec", container_name, "sh", "-c",
                               script], timeout=timeout)
    if rc != 0:
        out["detail"] = ("the container could not be checked: %s"
                         % (err or out_text or "").strip()[:200])
        return out
    text = out_text or ""

    # --- question 1: the shadow.
    shadowed = False
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] == PRIVATE_STATE_MOUNT \
                and parts[2] == "tmpfs":
            shadowed = True
            break
    out["shadowed"] = shadowed

    # --- question 2: the files.
    readable = []
    for line in text.splitlines():
        if line.startswith("READABLE "):
            readable.append(line.split(None, 1)[1].strip())
    # A listing that shows the private state's OWN ENTRIES is the
    # disclosure, even when the files themselves are unreadable.
    listing = []
    in_list = False
    for line in text.splitlines():
        if line.strip() == "W12LIST":
            in_list = True
            continue
        if line.strip() == "W12DONE":
            in_list = False
            continue
        if in_list and line.strip():
            listing.append(line.strip())
            readable.append("the listing shows %s" % line.strip())
    out["readable"] = readable
    out["listing"] = listing
    out["checked"] = True

    if readable:
        out["ok"] = False
        out["detail"] = ("the container could READ the platform's private "
                         "state: %s" % ", ".join(readable))
        return out
    if not shadowed:
        out["ok"] = False
        out["detail"] = ("the private state is not shadowed: %s is not a "
                         "tmpfs in the container's mount table"
                         % PRIVATE_STATE_MOUNT)
        return out
    out["ok"] = True
    out["detail"] = ("the private state is shadowed at %s and cannot be "
                     "read from inside the container"
                     % PRIVATE_STATE_MOUNT)
    return out


def _run(argv, timeout=180):
    try:
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout, check=False)
    except subprocess.TimeoutExpired as ex:
        return 124, (ex.stdout or "") if isinstance(ex.stdout, str) else "", \
            "TIMEOUT after %ss" % timeout
    except FileNotFoundError as ex:
        return 127, "", "NOT FOUND: %s (%s)" % (argv[0], ex)
    return r.returncode, r.stdout or "", r.stderr or ""


def map_path(path, base, outdir, binds=None):
    """The container path for a host path.

    Returns (container_path, mount_kind) where mount_kind is one of
    "plat", "out", "bind" or None (the path needs no mount of its own).

    The `outdir` is the JOB's own directory, and it is the ONLY thing
    bound read-write.  Mapping against the job's own directory -- not
    against the whole artifact root -- is what makes "no shared dirs"
    true: another job's directory is not mounted, so it is not
    reachable from inside.

    `binds` are EXTRA READ-ONLY mounts: (host_root, container_root)
    pairs.  A target that lives OUTSIDE the platform tree (a sample
    tree under /tmp, say) is not visible to the container otherwise, and
    a tool that cannot see its target fails with "the file does not
    exist" -- a message that blames the data instead of the mount.
    """
    if not path:
        return path, None
    ap = os.path.abspath(path)
    if outdir and ap.startswith(os.path.abspath(outdir)):
        return OUT_MOUNT + ap[len(os.path.abspath(outdir)):], "out"
    if base and ap.startswith(os.path.abspath(base)):
        return PLAT_MOUNT + ap[len(os.path.abspath(base)):], "plat"
    for host_root, container_root in (binds or []):
        hr = os.path.abspath(host_root)
        if ap == hr or ap.startswith(hr + os.sep):
            return container_root + ap[len(hr):], "bind"
    return ap, None


def _is_url(arg):
    """True when the argument is a URL rather than a path.

    A path mapper that mistakes "http://host:11434/api/tags" for a path
    turns it into "<mount>/http:/host:11434/api/tags" and the tool then
    talks to the wrong thing -- or to nothing.
    """
    if not arg or "://" not in arg:
        return False
    scheme = arg.split("://", 1)[0]
    return bool(scheme) and scheme[0].isalpha() and \
        all(c.isalnum() or c in "+-." for c in scheme)


def map_argv(argv, base, outdir, cwd=None, binds=None):
    """The container argv, and the mounts it needs.

    ONLY the arguments that are PATHS are mapped.  The program's own
    name -- `python3`, `nmap`, an absolute path to a binary -- is not
    a path into the platform tree, and mapping it would turn it into a
    path that does not exist inside the container.

    A RELATIVE path is resolved against the cwd the tool would have
    run in on the host, and THEN mapped.  The container's cwd is the
    mapped cwd, so a relative path that meant one thing on the host
    would mean another thing there.

    A URL is not a path at all and is left alone.
    """
    out = []
    for i, a in enumerate(argv):
        if i == 0:
            # the program: not mapped
            out.append(a)
            continue
        if _is_url(a):
            # A URL is not a path.  It carries a separator and an
            # absolute-looking tail ("http://host:11434/api/tags"), so
            # a naive path mapping turns it into a platform path and
            # the tool then asks the WRONG host for the wrong thing.
            # MEASURED 2026-12-11: the local-model route tool failed
            # with "unknown url type: '/plat/http:/127.0.0.1:35517'".
            out.append(a)
            continue
        if a.startswith("/"):
            cp, _kind = map_path(a, base, outdir, binds=binds)
            out.append(cp)
        elif os.sep in a or a in (".", ".."):
            # A relative PATH (not a bare option like `-d` or `--json`).
            # It is resolved against the PLATFORM BASE, because that is
            # the tree the platform's own tools are addressed from; the
            # cwd is the artifact directory, and a relative path
            # resolved against it would land outside the tree.
            host_path = os.path.join(base, a)
            cp, _kind = map_path(host_path, base, outdir, binds=binds)
            out.append(cp)
        else:
            out.append(a)
    return out


def _image_env(image):
    """The environment variables the IMAGE itself carries.

    Docker adds an image's own ENV to every container.  So the
    sandbox's environment is not what the tool declared -- it is the
    image's variables PLUS the declared ones.  The names are read from
    the image so nothing is guessed.
    """
    rc, out, err = _run([DOCKER, "image", "inspect", "-f",
                         "{{range .Config.Env}}{{println .}}{{end}}",
                         image], timeout=60)
    if rc != 0:
        return {}
    env = {}
    for line in (out or "").splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip()
    return env


def container_state(container_name):
    """The container's ACTUAL state, read back from docker.

    This is what makes the receipt a measurement rather than a claim:
    the root mount's options, the mounts, and the environment are all
    read from the running container.
    """
    state = {"root_read_only": None, "mounts": [], "env_names": []}
    rc, out, err = _run([DOCKER, "exec", "-u", "0", container_name, "sh", "-c",
                         "grep ' / ' /proc/mounts; echo ---; env"], timeout=60)
    if rc != 0:
        state["error"] = (err or out).strip()[:200]
        return state
    root_line = ""
    env_names = []
    for line in (out or "").splitlines():
        if line.startswith("---"):
            continue
        if not root_line:
            parts = line.split()
            if len(parts) >= 4 and parts[1] == "/":
                root_line = line
        if "=" in line:
            env_names.append(line.split("=", 1)[0].strip())
    state["root_read_only"] = bool(root_line) and " ro" in (root_line + " ")
    state["root_mount"] = root_line
    state["env_names"] = sorted(n for n in env_names if n)
    rc2, mounts, _e2 = _run([DOCKER, "inspect", "-f",
                             "{{range .Mounts}}{{.Type}}|{{.Source}}|"
                             "{{.Destination}}|{{.RW}}\n{{end}}",
                             container_name], timeout=60)
    if rc2 == 0:
        for line in (mounts or "").splitlines():
            if line.strip():
                state["mounts"].append(line.strip())
    return state


def run_sandboxed(argv, cwd, timeout=600, base=None, outdir=None,
                   image=DEFAULT_IMAGE, env=None, task_id="w14",
                   network="none", target=None, loopback=False):
    """Run argv INSIDE the sandbox.  Returns a receipt dict.

    The receipt carries:
      rc / stdout / stderr   -- what the tool produced
      sandbox                -- the container's measured state
      container              -- the container's name
      removed                -- whether the container was removed

    `target` is the path the tool is ABOUT.  When it lives outside the
    platform tree it is bound READ-ONLY at /target, because a container
    that cannot see its target fails with "the file does not exist" --
    a message that blames the data for a missing mount.
    """
    if shutil.which(DOCKER) is None:
        raise SandboxExecError("%s is not installed" % DOCKER)
    base = base or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # The JOB's own directory is the writable mount.  It is the
    # adapter's outdir: the place the adapter writes its side files
    # and where the tool writes its outputs.
    outdir = os.path.abspath(outdir) if outdir else os.path.join(
        base, "work", "hex", "artifacts", "job")
    os.makedirs(outdir, exist_ok=True)

    # The target's read-only bind, when the target is outside the
    # platform tree and outside the job's own directory.
    binds = []
    target_mount = None
    if target:
        tp = os.path.abspath(target)
        under_base = tp.startswith(os.path.abspath(base) + os.sep)
        under_out = tp.startswith(os.path.abspath(outdir) + os.sep)
        if not under_base and not under_out and os.path.exists(tp):
            target_mount = "/target"
            binds.append((tp, target_mount))

    c_argv = map_argv(argv, base, outdir, cwd=cwd, binds=binds)
    # The cwd is the job's OWN output directory.  It must land INSIDE
    # the one writable mount, or the container cannot chdir into it and
    # the tool fails for a reason that has nothing to do with the tool.
    c_cwd, _kind = map_path(cwd, base, outdir, binds=binds)
    if not c_cwd.startswith(OUT_MOUNT):
        # The cwd is outside the artifact root: it cannot be the
        # container's cwd.  The container's cwd is the root of the one
        # writable mount instead.
        c_cwd = OUT_MOUNT

    # THE NETWORK MODE IS RESOLVED, NOT TAKEN ON TRUST.  MEASURED
    # 2026-12-14 (round 21): `host` and `bridge` both reach the cloud
    # metadata service, which on this host returns the instance's ROOT
    # PASSWORD to a request carrying `Authorization: Bearer Oracle`.
    requested_network = (network or "none").strip().lower()
    network, network_note = resolve_network(network, loopback=loopback)
    egress = egress_env(network)
    if egress:
        env = dict(env or {})
        env.update(egress)
    # The forwarder must be UP before the container is created: a
    # container on the internal network with a proxy that is not there
    # has no way out at all, which is a bound, but it is a bound that
    # makes the tool fail for a reason that has nothing to do with the
    # tool.  And it FAILS CLOSED -- no forwarder means no host
    # network as a consolation prize.
    egress_state = {"requested": requested_network,
                    "granted": network, "note": network_note,
                    "allowed": [], "forwarder": False,
                    # A DECLARED EXCEPTION is reported as such: the
                    # receipt must not let a reader think the host's
                    # network is a bound.
                    #
                    # MEASURED 2026-12-14 (round 22): the flag used to
                    # be `network != "host"`, which said `bounded: True`
                    # for EVERY mode the platform had not measured --
                    # including docker's own `default` alias for the
                    # bridge, which reaches the instance's root
                    # password.  The flag now says what is TRUE: the
                    # reach is bounded when the container's network has
                    # no route out, and that is only true for `none`
                    # and for the internal network WITH the forwarder
                    # in front of it.
                    "bounded": network in ("none", EGRESS_NETWORK),
                    "loopback_exception": bool(loopback)}
    if egress:
        ok, detail = ensure_egress_forwarder()
        egress_state["forwarder"] = bool(ok)
        egress_state["detail"] = detail
        if not ok:
            raise SandboxExecError(
                "the tool needed the network, the internal egress "
                "network could not be set up, and the platform does "
                "not fall back to the host's network: %s" % detail)
        # THE RECEIPT REPORTS THE ALLOWLIST THAT IS IN FORCE -- the
        # one the RUNNING forwarder enforces -- not the one this
        # process would configure.  MEASURED 2026-12-14 (round 22):
        # the two can disagree, and the receipt used to report the
        # configured one.
        enforced = egress_forwarder_enforced()
        egress_state["allowed"] = ["%s:%d" % (h, p)
                                   for h, p in (enforced or
                                                egress_allowed_destinations())]
        egress_state["allowed_source"] = ("enforced" if enforced
                                          else "configured")

    sandbox = agent_sandbox.AgentSandbox(task_id, image=image,
                                         network=network)
    # The container name carries the task and a nonce, so two tasks
    # never collide and a leftover is visibly a leftover.
    try:
        sandbox.create()
    except agent_sandbox.SandboxError as ex:
        raise SandboxExecError(str(ex))

    try:
        # The mounts: the platform tree read-only, the artifact root
        # read-write, and NOTHING else.  The agent_sandbox.AgentSandbox
        # created the container WITHOUT mounts, so the container is
        # replaced by one with the mounts -- the first one is removed
        # first, so no container is left behind.
        sandbox.remove()
        dockargv = [DOCKER, "run", "-d", "--name", sandbox.container_name,
                    "--network", network,
                    "--read-only",
                    "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m,mode=1777",
                    "--tmpfs", "/run:rw,nosuid,nodev,size=16m",
                    "--cap-drop", "ALL",
                    "--security-opt", "no-new-privileges",
                    "--pids-limit", "256",
                    "--memory", "1g",
                    # The container runs as the HOST user.  The
                    # capabilities are all dropped, so the container
                    # has no DAC_OVERRIDE: a root that cannot override
                    # permissions cannot read the analyst's artifact
                    # directory either, and the tool would fail for a
                    # reason that has nothing to do with the tool.
                    "--user", "%d:%d" % (os.getuid(), os.getgid())]
        # The environment is SET, not inherited: docker adds the IMAGE's
        # own variables to every container unless they are overridden,
        # so the declared environment is written for every name the
        # image carries as well as the three the sandbox wants.  The
        # names are the image's, so they are read from the image rather
        # than guessed.
        #
        # MEASURED 2026-12-14 (round 20): the image's names are CLEARED
        # when they match the iron rule's secret patterns.  The image
        # `hexagent-tools:1.2` carries `GPG_KEY`, and the iron rule's
        # own probe -- run against the container a tool actually runs in
        # -- FAILED on it (`suspicious=['GPG_KEY']`), while the probe's
        # OWN container (alpine, no mounts, four variables) reported
        # PASS.  So the rule was being satisfied by a container nobody
        # ran a tool in.
        #
        # `--env NAME=` clears the value and keeps the name; omitting
        # the name would leave the image's own value in place, because
        # docker's `--env` ADDS to the image's environment.
        declared = dict(agent_sandbox.SANDBOX_ENV)
        if env:
            for k, v in env.items():
                if k in ("HOME", "PATH", "LANG"):
                    continue
                declared[k] = v
        image_env = _image_env(image)

        # THE PLATFORM'S OWN ENVIRONMENT IS CHECKED, NOT SCRUBBED.
        #
        # The IMAGE's secret-looking names are cleared -- they belong to
        # the image, not to the platform, and the image cannot be asked
        # to change.  But the platform's OWN declared environment is
        # the platform's business: a secret there is a REFUSAL, loudly,
        # because silently clearing it would hand the tool a container
        # that does not have the variable it was told to use -- a job
        # that fails for a reason that has nothing to do with the tool.
        #
        # So the two halves are handled differently, and the difference
        # is the point: the image's environment is a THIRD PARTY's, and
        # the platform's is its own.
        own_suspicious, own_secret_values = rule_violations(declared)
        if own_suspicious or own_secret_values:
            sandbox.remove()
            raise SandboxExecError(
                "the platform's own sandbox environment violates the iron "
                "rule's no-secrets demand, so the tool was not run: %s"
                % _describe_violations(own_suspicious, own_secret_values))

        declared, cleared_names = scrubbed_env(image_env, declared)
        for k, v in sorted(declared.items()):
            dockargv += ["--env", "%s=%s" % (k, v)]
        dockargv += ["--volume", "%s:%s:ro" % (os.path.abspath(base),
                                              PLAT_MOUNT)]
        dockargv += ["--volume", "%s:%s:rw" % (outdir, OUT_MOUNT)]
        if target_mount:
            # The target, READ-ONLY.  A sandbox that cannot see the
            # thing it is asked about reports the target as missing.
            dockargv += ["--volume", "%s:%s:ro" % (os.path.abspath(target),
                                                  target_mount)]
        # THE PRIVATE STATE IS SHADOWED.
        #
        # MEASURED 2026-12-14 (round 18): before this, a container
        # could read `/plat/work/hex/api-token` and used the token it
        # found there to drive the platform's own API (`GET /api/tools`
        # -> 200, `POST /api/cases` -> 201).  A read-only mount is
        # still a read.
        #
        # The shadow is a tmpfs, so it costs no disk, and it is READ-ONLY
        # so the container cannot write into it either.  It is EMPTY, so
        # the private state is not merely hidden -- it is ABSENT, and a
        # tool that looks for the token finds no file rather than an
        # empty one it might mistake for a malformed credential.
        #
        # It is added AFTER the `--volume` so it takes precedence over
        # the `/plat` bind: MEASURED, docker applies the mounts in the
        # order they are given, and the tmpfs over a subdirectory of a
        # read-only bind shadows that subdirectory while the rest of
        # the bind stays visible.
        dockargv += ["--tmpfs", "%s:ro,size=%s"
                     % (PRIVATE_STATE_MOUNT, PRIVATE_STATE_SHADOW_SIZE)]
        dockargv += [image, "sleep", "3600"]
        rc, out, err = _run(dockargv, timeout=180)
        # THE CONTAINER IS MARKED AS CREATED BEFORE THE RESULT IS
        # JUDGED, so the failure path can remove it.
        #
        # MEASURED 2026-12-14 (round 20): `docker run -d` CREATES the
        # container and then STARTS it, and a container that fails to
        # START still exists -- in the `Created` state, with the daemon
        # holding it.  MEASURED: a container that could not mount the
        # private-state shadow was left behind in exactly that state.
        #
        # `sandbox.created` was set only AFTER a successful run, so on
        # the failure path `sandbox.remove()` was a NO-OP -- it removes
        # only a container the object believes it created -- and the
        # half-built container was left behind.  A container nobody
        # removed is a container nobody can check.
        #
        # So the flag is set UNCONDITIONALLY once docker has had its
        # turn.  `docker rm -f` on a name that does not exist fails
        # harmlessly, and the container name carries a nonce, so it
        # cannot collide with another task's container.
        sandbox.created = True
        if rc != 0:
            sandbox.remove()
            raise SandboxExecError("could not create the sandboxed "
                                    "container: %s"
                                    % (err or out).strip()[:300])

        state = container_state(sandbox.container_name)

        # THE IRON RULE'S `no_secrets` DEMAND IS CHECKED ON THE REAL
        # CONTAINER, BEFORE THE TOOL RUNS.
        #
        # MEASURED 2026-12-14 (round 20): the iron rule's own probe
        # builds its OWN container -- alpine, no mounts, four variables
        # -- and that is NOT the container a tool runs in.  So the rule
        # was satisfied by a container nobody ran a tool in, while the
        # container a tool ACTUALLY runs in carried `GPG_KEY` (from the
        # image's own `ENV`) and the probe -- pointed at the real
        # container -- reported `passed=False`.
        #
        # So the probe is RUN HERE, against the container the tool is
        # about to run in.  The probe itself is another window's line
        # (`tools/agent_sandbox.py`, W14's), so it is NOT edited: it is
        # CALLED.  A guard that is copied is a second guard that drifts;
        # a guard that is called is the same guard.
        #
        # It fails closed, like the containment check: a container whose
        # environment could not be read has an UNKNOWN environment, and
        # unknown is not safe.
        secrecy = check_secrecy(sandbox, image_env=image_env,
                                 scrubbed=declared, cleared=cleared_names)
        state["secrecy"] = secrecy
        if not secrecy.get("ok"):
            return {
                "rc": 126, "stdout": "",
                "stderr": ("the sandbox's environment did not satisfy the "
                           "iron rule's no-secrets demand, so the tool was "
                           "not run: %s"
                           % (secrecy.get("detail") or "unknown")),
                "timed_out": False,
                "container": sandbox.container_name,
                "image": image,
                "sandbox": state,
                # THE EGRESS POLICY IS PART OF THE RECEIPT, TOO.  A
                # receipt that says only "the tool ran" does not say
                # what it could reach while it ran.
                "egress": egress_state,
                "argv": c_argv,
                "cwd": c_cwd,
                "secrecy": secrecy,
                "not_run": True,
            }

        # THE CONTAINMENT IS CHECKED BEFORE THE TOOL RUNS.
        #
        # MEASURED 2026-12-14 (round 19): the shadow is the ONLY thing
        # between a container that reads untrusted content and the
        # platform's own bearer token.  Round 18 added the shadow; this
        # round adds the CHECK, because a guard nobody runs is a note.
        #
        # The check asks the container ITSELF two questions, from inside:
        #   1. is the private state still SHADOWED?  MEASURED, the
        #      shadow appears in the container's own `/proc/mounts` as
        #      `tmpfs /plat/work/hex tmpfs ro,...`, and `docker inspect`
        #      does NOT report it -- so the mount table has to be read
        #      from inside, or the shadow cannot be seen at all.
        #   2. can the private state actually be READ?  A shadow that is
        #      mounted over the wrong path, or with the wrong mode, is
        #      a shadow that hides nothing.  So the check reads the
        #      files themselves.
        #
        # IT FAILS CLOSED, AND IT FAILS BEFORE THE TOOL RUNS.  A
        # container whose containment is UNKNOWN must not be handed the
        # untrusted content at all -- checking after the tool ran would
        # only notice the escape, not prevent it.  A container that
        # cannot be checked is a container whose containment is unknown,
        # and unknown is not safe.
        containment = check_containment(sandbox.container_name,
                                        base=base)
        state["containment"] = containment
        if not containment.get("ok"):
            return {
                "rc": 126, "stdout": "",
                "stderr": ("the sandbox was not contained, so the tool was "
                           "not run: %s"
                           % (containment.get("detail") or "unknown")),
                "timed_out": False,
                "container": sandbox.container_name,
                "image": image,
                "sandbox": state,
                "argv": c_argv,
                "cwd": c_cwd,
                "containment": containment,
                "not_run": True,
            }

        full = [DOCKER, "exec", "-w", c_cwd, sandbox.container_name] + c_argv
        try:
            r = subprocess.run(full, capture_output=True, text=True,
                               timeout=timeout, check=False)
            rc, out, err = r.returncode, r.stdout or "", r.stderr or ""
            timed_out = False
        except subprocess.TimeoutExpired as ex:
            rc = 124
            out = ex.stdout or ""
            err = ex.stderr or ""
            if isinstance(out, bytes):
                out = out.decode("utf-8", "replace")
            if isinstance(err, bytes):
                err = err.decode("utf-8", "replace")
            timed_out = True
        # THE CONTAINMENT WAS CHECKED BEFORE THE TOOL RAN (see above),
        # so it is already in `state`.

        return {
            "rc": rc, "stdout": out, "stderr": err,
            "timed_out": timed_out,
            "container": sandbox.container_name,
            "image": image,
            "sandbox": state,
            "argv": c_argv,
            "cwd": c_cwd,
            "containment": containment,
            "secrecy": secrecy,
            "egress": egress_state,
        }
    finally:
        # The container is removed whatever happened: a sandbox that
        # leaves state behind is not disposable.
        sandbox.remove()
