#!/usr/bin/env python3
"""G4 report layers: the six-layer behaviour report.

THE PROBLEM THIS EXISTS FOR
----------------------------
The dig report (`work/reports/commercial-platform-dig-2026-12-10.md`)
names the template that commercial sandboxes use, and names the six
layers explicitly:

    Verdict -> ATT&CK mapping -> indicator list -> process tree ->
    network flows -> attachments

with two additions it calls out:

    * the process tree carries PID + the FULL command line + injection
      markers;
    * the network flows are NORMALISED and split by DNS / HTTP / TCP;
    * and the confidence + rerun advice (a zero-behaviour sample's
      verdict can only be "undetermined").

The verdict / confidence / rerun-advice half of that lives in
`verdict.py`.  This module builds the OTHER layers:

    LAYER 2  ATT&CK mapping    -- which techniques the OBSERVED signals
                                   support, and which signal supports
                                   each one.  A technique with no
                                   supporting signal is not listed.
    LAYER 3  indicator list    -- the artefacts a reader can act on:
                                   the sample's hash, the paths it
                                   touched, the hosts it reached.
    LAYER 5  network flows     -- the network events NORMALISED, split
                                   by DNS / HTTP / TCP, with the
                                   direction and the outcome.
    LAYER 6  attachments       -- the artefacts on disk, with their
                                   size and their SHA-256, so a reader
                                   can check that what they are
                                   looking at is what the report is
                                   about.

Layers 1 (verdict) and 4 (process tree) come from `verdict.py` and
`trace_parse.build_process_tree`.

THE HONESTY RULE
----------------
Every entry in every layer carries the evidence it was derived from, and
the ATT&CK mapping in particular cites the SIGNAL that supports each
technique.  A technique that a generic sandbox would list because it is
"typical of malware" is NOT listed here, because nothing in this run
established it.  The mapping is a reading of the capture, not a
fingerprint match against a signature database -- and the report says
so, because a reader who thinks it is a signature match will trust it
more than it deserves.
"""
import hashlib
import os

#: The ATT&CK mapping.  Each entry maps a SIGNAL NAME to the technique
#: it supports.
#:
#: The mapping is deliberately narrow: each technique is listed only for
#: a signal that DIRECTLY evidences it, and the reason says why.  A
#: technique with no signal is not listed, so the mapping never claims
#: more than the capture established.
ATTACK_MAP = {
    "persistence.startup": [
        ("T1547", "Boot or Logon Autostart Execution",
         "the sample opened a path that names a startup mechanism "
         "(cron/systemd/init.d/autostart) for writing"),
    ],
    "persistence.location": [
        ("T1105", "Ingress Tool Transfer",
         "the sample attempted to place a file outside the sandbox's "
         "scratch space, i.e. where it would be available to a later "
         "execution"),
    ],
    "collection.read.sensitive": [
        ("T1552.001", "Credentials In Files",
         "the sample opened a path that names a credentials location "
         "(a home directory, id_rsa, .aws, .netrc, a shadow file)"),
    ],
    "defense.evasion": [
        ("T1622", "Debugger Evasion",
         "the sample called ptrace, or opened a file that names a "
         "debugger/VM detection artefact"),
    ],
    "discovery.environment": [
        ("T1082", "System Information Discovery",
         "the sample read the environment with getenv"),
    ],
    "network.dns.resolution": [
        ("T1071.004", "Application Layer Protocol: DNS",
         "the sample called a DNS resolution entry point"),
    ],
    "network.connect.external": [
        ("T1095", "Non-Application Layer Protocol",
         "the sample opened a connection to a host that is not on the "
         "loopback interface"),
    ],
    "network.connect.succeeded": [
        ("T1071", "Application Layer Protocol",
         "the sample completed a connection to a non-loopback host"),
    ],
    "network.listener": [
        ("T1095", "Non-Application Layer Protocol",
         "the sample opened a listening socket"),
    ],
    "process.exec": [
        ("T1059", "Command and Scripting Interpreter",
         "the sample executed another program"),
    ],
    "evasion.rename": [
        ("T1027", "Obfuscated Files or Information",
         "the sample renamed a file it had written"),
    ],
    "permissions.changed": [
        ("T1222", "File and Directory Permissions Modification",
         "the sample changed a file's permissions"),
    ],
    "registry.write": [
        ("T1112", "Modify Registry",
         "the sample wrote to a registry hive path"),
    ],
}


def build_attack_mapping(signals):
    """The ATT&CK techniques the OBSERVED signals support.

    Every entry cites the signal that supports it.  A technique with no
    supporting signal is not listed.
    """
    out = []
    seen = {}
    for s in signals:
        for tid, tname, why in ATTACK_MAP.get(s["name"], []):
            entry = seen.get(tid)
            if entry is None:
                entry = {"technique_id": tid, "technique": tname,
                         "supported_by": [], "reasons": []}
                seen[tid] = entry
                out.append(entry)
            entry["supported_by"].append(s["name"])
            entry["reasons"].append(why)
    return out


def build_indicators(report, sample_path=None):
    """The indicator list: what a reader can act on.

    Every indicator carries the channel it came from, so it can be
    checked against the capture.
    """
    ch = report.get("channels") or {}
    files = ch.get("file") or {}
    net = ch.get("network") or {}
    api = ch.get("api_calls") or {}

    ind = []

    def add(kind, value, channel, detail=None):
        if value in (None, ""):
            return
        if any(i["value"] == value and i["type"] == kind for i in ind):
            return
        ind.append({"type": kind, "value": value, "channel": channel,
                    "detail": detail})

    # The sample itself: its hash is the indicator that names it.
    if sample_path and os.path.exists(sample_path):
        digest = _sha256(sample_path)
        if digest:
            add("sha256", digest, "file",
                "the sample as it was run: %s" % os.path.basename(sample_path))

    # The paths it wrote: these are the artefacts a responder looks for.
    for ev in files.get("events") or []:
        if ev.get("kind") == "write" and ev.get("path"):
            add("file-write", ev["path"], "file",
                "the write %s" % ("succeeded" if not ev.get("errno")
                                  else "was ATTEMPTED and failed (%s) -- the "
                                       "sandbox made it fail"
                                       % ev.get("errno")))
        if ev.get("kind") == "rename" and ev.get("path2"):
            add("file-rename", ev["path2"], "file",
                "renamed from %s" % ev.get("path"))

    # The hosts it reached.
    for att in net.get("connect_attempts") or []:
        if att.get("peer"):
            # MEASURED 2026-12-10: the report's `connect_attempts`
            # entries carry the outcome under the key **"result"**, not
            # "ret" -- so `str(None).startswith("0")` was False and
            # EVERY connect was reported as "failed", including one that
            # returned 0.
            ret = att.get("result", att.get("ret"))
            add("network-peer", att["peer"], "network",
                "connect %s" % ("succeeded" if str(ret).startswith("0")
                                else "failed (%s)" % att.get("errno")))
    for name in ("getaddrinfo", "gethostbyname"):
        for host in (api.get("arguments") or {}).get(name, []):
            add("hostname", host, "api",
                "resolved by %s" % name)

    return ind


def build_flows(report):
    """The network flows, NORMALISED and split by kind.

    The split is DNS / HTTP / TCP, because those are different questions
    a reader asks: "who did it look up", "what did it fetch", "what did
    it talk to".  A flow carries its direction, its peer and its
    OUTCOME -- a refused connection and a completed one are different
    findings, and collapsing them would lose the distinction that the
    sandbox's isolation exists to make.
    """
    ch = report.get("channels") or {}
    net = ch.get("network") or {}
    api = ch.get("api_calls") or {}

    dns = []
    for name in ("getaddrinfo", "gethostbyname"):
        for host in (api.get("arguments") or {}).get(name, []):
            dns.append({"host": host, "api": name})

    tcp = []
    for ev in net.get("events") or []:
        kind = ev.get("kind")
        if kind == "create":
            tcp.append({"kind": "socket", "pid": ev.get("pid"),
                        "domain": ev.get("domain"), "type": ev.get("type"),
                        "proto": ev.get("proto")})
        elif kind == "connect":
            tcp.append({"kind": "connect", "pid": ev.get("pid"),
                        "peer": ev.get("peer"), "result": ev.get("ret"),
                        "errno": ev.get("errno")})
        elif kind == "bind":
            tcp.append({"kind": "bind", "pid": ev.get("pid"),
                        "local": ev.get("local")})
        elif kind == "listen":
            tcp.append({"kind": "listen", "pid": ev.get("pid")})
        elif kind == "send":
            tcp.append({"kind": "send", "pid": ev.get("pid"),
                        "peer": ev.get("peer"), "bytes": ev.get("bytes")})
        elif kind == "recv":
            tcp.append({"kind": "recv", "pid": ev.get("pid"),
                        "peer": ev.get("peer"), "bytes": ev.get("bytes")})

    # HTTP is separated because it is the flow a reader most often wants
    # -- but on this host the network channel is SYSCALL-level and the
    # sandbox denies every outbound connection, so HTTP is almost always
    # empty.  The layer says so rather than pretending.
    http = []
    for ev in tcp:
        if ev.get("kind") != "connect":
            continue
        peer = ev.get("peer") or ""
        if ":80" in peer or ":443" in peer or ":8080" in peer:
            http.append({"peer": peer, "result": ev.get("result"),
                         "errno": ev.get("errno")})

    return {
        "dns": dns,
        "http": http,
        "tcp": tcp,
        "note": ("the network channel is SYSCALL-level on this host, so "
                 "there is no packet-level HTTP parsing: the HTTP layer "
                 "is derived from the connect() syscalls' ports"),
    }


def build_attachments(run, report=None):
    """The artefacts on disk, with their size and their SHA-256.

    An attachment list without hashes is a list of filenames, and a
    filename can be anything.  With the hash, a reader can check that
    the trace they are reading is the trace the report is about.
    """
    out = []
    workdir = run.get("workdir")
    if not workdir or not os.path.isdir(workdir):
        return out
    seen = set()
    for sub in ("out", "trace", ""):
        base = os.path.join(workdir, sub) if sub else workdir
        if not os.path.isdir(base):
            continue
        for name in sorted(os.listdir(base)):
            path = os.path.join(base, name)
            if not os.path.isfile(path) or path in seen:
                continue
            seen.add(path)
            size = os.path.getsize(path)
            digest = _sha256(path)
            out.append({
                "name": name,
                "path": path,
                "bytes": size,
                "sha256": digest,
                "role": _attachment_role(name),
            })
    return out


def _attachment_role(name):
    n = name.lower()
    if "syscall_trace" in n:
        return "the syscall channel's raw trace (written on the HOST, "
    if "probe_trace" in n:
        return "the isolation probe's raw trace"
    if "api_capture" in n:
        return "the API channel's capture"
    if n == "run.json":
        return "this run's record"
    if n.endswith(".sample"):
        return "the trace filtered to the sample's process subtree"
    return "artefact"


def _sha256(path):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None
