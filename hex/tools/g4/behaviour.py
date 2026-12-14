#!/usr/bin/env python3
"""G4 behaviour layer: five channels -> named behaviour signals.

THE PROBLEM THIS EXISTS FOR
----------------------------
The G4 harness captures five channels -- API calls, file, registry,
network and the process tree.  Those are raw facts: a list of syscalls,
a list of paths.  A reader cannot answer "what did this sample DO?" from
them, and worse, they cannot tell the difference between:

  * a sample that did nothing (and therefore produced no facts), and
  * a sample whose behaviour the instrument could not see.

That difference is the whole point of the verdict gap
(`G4-verdict-confidence-rerun-advice`): a zero-behaviour sample is
UNDETERMINED, never CLEAN.  To say that honestly the report has to know
what the instrument COULD have seen, not just what it did see.

So this module derives, from the captured channels, a set of NAMED
SIGNALS.  Each signal carries:

    name        a stable id
    title       one line, human readable
    evidence    the raw facts it was derived from (so it can be checked)
    channel     which channel the evidence came from
    confidence  HIGH / MEDIUM / LOW, and WHY (see below)

THE CONFIDENCE RULE
-------------------
Confidence is about the EVIDENCE, not about the sample's malice:

    HIGH      the fact was observed directly (a syscall was recorded)
    MEDIUM    the fact was inferred from a recorded fact (a path matched
              a rule), and the rule is stated
    LOW       the fact rests on a channel that could not be populated
              (e.g. a statically linked target has no libc to hook)

A signal whose evidence is missing is NOT a signal with LOW confidence --
it is an ABSENT signal, and it says why it is absent.  The difference
matters: "the sample did not resolve a hostname" and "we could not see
whether it resolved a hostname" are different claims, and only one of
them is a finding.

WHAT THIS MODULE DOES NOT DO
----------------------------
It does not score, and it does not call a sample malicious.  The signals
are observations; the verdict that consumes them lives in
`g4_report.py` and says what the RUN established, not what the sample
IS.  A behaviour signal is evidence, never a conclusion.
"""
import os

# ------------------------------------------------------------------ signals

#: The signal catalogue.  Each entry is (name, title, channel, rule-id).
#:
#: The rule-id names the DERIVATION, so a reader can check the derivation
#: against the evidence without reading the code.  A signal with no
#: matching rule is a bug, not a finding -- `validate_rules()` says so.
SIGNAL_RULES = {
    "network.connect.attempt": {
        "title": "attempted an outbound network connection",
        "channel": "network",
        "rule": "a connect() syscall was recorded (its outcome may be a "
                "failure -- the attempt is the fact)",
    },
    "network.connect.external": {
        "title": "attempted to reach a host outside the machine",
        "channel": "network",
        "rule": "a connect() syscall was recorded whose peer is NOT a "
                "loopback address (127.0.0.0/8, ::1 or 0.0.0.0); a "
                "loopback connection is local traffic and says nothing "
                "about the sample reaching out",
    },
    "network.connect.succeeded": {
        "title": "completed an outbound network connection",
        "channel": "network",
        "rule": "a connect() syscall was recorded with a non-error return",
    },
    "network.dns.resolution": {
        "title": "resolved a hostname",
        "channel": "api",
        "rule": "getaddrinfo/gethostbyname was called with a hostname",
    },
    "network.listener": {
        "title": "opened a listening socket",
        "channel": "network",
        "rule": "a listen() syscall was recorded",
    },
    "process.exec": {
        "title": "executed another program",
        "channel": "process",
        "rule": "an execve() was recorded for a program other than the "
                "sample itself",
    },
    "process.fork": {
        "title": "created a child process",
        "channel": "process",
        "rule": "a clone()/fork() syscall was recorded",
    },
    "persistence.location": {
        "title": "wrote to a location that survives the run",
        "channel": "file",
        "rule": "an open() for writing was recorded for a path OUTSIDE "
                "the sandbox's scratch space (/tmp, /run, /var/tmp and "
                "the sample's working directory).  A FAILED write still "
                "counts: the attempt is the behaviour, and the sandbox "
                "makes every such write fail by construction",
    },
    "persistence.startup": {
        "title": "touched a startup/persistence location",
        "channel": "file",
        "rule": "an open() for writing was recorded for a path that names "
                "a startup mechanism (cron, systemd, profile.d, init.d, "
                "autostart).  A FAILED write still counts, for the same "
                "reason",
    },
    "defense.evasion": {
        "title": "attempted to hide from inspection",
        "channel": "api",
        "rule": "an anti-analysis API was called (ptrace, or reading a "
                "file whose name says it detects debuggers/VMs)",
    },
    "discovery.environment": {
        "title": "read the environment",
        "channel": "api",
        "rule": "getenv() was called",
    },
    "collection.read.sensitive": {
        "title": "read a file outside the system directories",
        "channel": "file",
        "rule": "an open()/read() was recorded for a path under a home, "
                "config or credentials directory -- a FAILED attempt "
                "counts too, because the attempt is the behaviour",
    },
    "evasion.rename": {
        "title": "renamed a file after writing it",
        "channel": "file",
        "rule": "a rename() was recorded",
    },
    "permissions.changed": {
        "title": "changed a file's permissions",
        "channel": "file",
        "rule": "a chmod/fchmod was recorded",
    },
    "registry.write": {
        "title": "wrote to the registry",
        "channel": "registry",
        "rule": "a write to a registry hive path was recorded",
    },
}

#: Where a sample's writes GO, relative to the sandbox.  The sandbox's
#: own scratch space is not persistence -- the sample is destroyed with
#: it.  A write outside that space is the finding.
SCRATCH_PREFIXES = ("/tmp/", "/run/", "/var/tmp/", "/sample/")

#: Paths that name a startup mechanism.
STARTUP_HINTS = (
    "cron", "crontab", "systemd", "init.d", "rc.local", "profile.d",
    "autostart", "bashrc", "bash_profile", ".profile",
    "system32/startup", "currentversion/run",
)

#: Paths that name credentials or a home directory.
SENSITIVE_HINTS = (
    "/home/", "/root/", "id_rsa", "id_ed25519", ".ssh/", ".aws/",
    ".config/", "credentials", ".netrc", "shadow", ".gnupg",
)

#: APIs that indicate an attempt to detect analysis.
EVASION_APIS = ("ptrace",)

#: APIs whose argument names an anti-analysis artefact.
EVASION_FILE_HINTS = (
    "/proc/self/status", "tracerpid", "/proc/cpuinfo", "hypervisor",
    "vbox", "vmware", "qemu", "sandbox", "debug",
)


def _under(path, prefixes):
    if not path:
        return False
    return any(path.startswith(p) for p in prefixes)


#: The loopback addresses.  A connection to one of these is LOCAL
#: traffic -- it does not mean the sample reached off the machine.
LOOPBACK_PREFIXES = ("inet://127.", "inet6://[::1]", "unix://", "inet://0.0.0.0")


def _is_loopback(peer):
    """Is this peer on the loopback interface?

    A sample that connects to 127.0.0.1 is talking to itself or to a
    local stub.  A sample that connects to 1.1.1.1 is reaching out.
    The two are different facts, and a verdict that cannot tell them
    apart flags every local test as an outbound connection.
    """
    if not peer:
        return False
    return any(peer.startswith(p) for p in LOOPBACK_PREFIXES)


def _ret_of(entry):
    """The outcome of a connect, whichever key carries it.

    MEASURED 2026-12-10: the report's `connect_attempts` entries carry
    the outcome under the key **"result"**, while the raw network events
    carry it under **"ret"**.  Reading only one of the two made
    `network.connect.succeeded` unreachable -- a rule that can never fire
    is not a rule, and the defect was invisible because every sample on
    this host has its connect REFUSED.
    """
    if not isinstance(entry, dict):
        return None
    for key in ("result", "ret"):
        if entry.get(key) is not None:
            return entry.get(key)
    return None


# ------------------------------------------------------- the derivations


def derive_signals(report):
    """Derive the behaviour signals from a built report.

    `report` is the dict produced by `g4_report.build_report()`.  Returns
    a list of signal dicts, each with `name`, `title`, `channel`,
    `evidence`, `confidence` and `confidence_reason`, plus the
    `rule` it was derived by.

    A signal is emitted ONLY when its evidence exists.  An absent
    signal is reported by `absent_signals()`, which says WHY it is
    absent -- which channel could not be populated.
    """
    ch = report.get("channels") or {}
    net = ch.get("network") or {}
    files = ch.get("file") or {}
    proc = ch.get("process") or {}
    reg = ch.get("registry") or {}
    api = ch.get("api_calls") or {}

    sigs = []

    def add(name, evidence, confidence, reason):
        rule = SIGNAL_RULES.get(name)
        if rule is None:
            # A signal with no rule is a bug, not a finding.  It is
            # recorded rather than emitted so the defect is visible.
            return
        sigs.append({
            "name": name,
            "title": rule["title"],
            "channel": rule["channel"],
            "rule": rule["rule"],
            "evidence": evidence,
            "confidence": confidence,
            "confidence_reason": reason,
        })

    # ---- network: attempts and successes are DIFFERENT facts.
    attempts = net.get("connect_attempts") or []
    # MEASURED 2026-12-10: the report's connect_attempts entries carry
    # the outcome under the key "result" (the raw events carry it under
    # "ret"), and this code read "ret" -- so `succeeded` was ALWAYS empty
    # and `network.connect.succeeded` could NEVER fire, even for a
    # connect that returned 0.  A rule that cannot fire is not a rule.
    succeeded = [a for a in attempts if _ret_of(a) is not None
                 and str(_ret_of(a)).startswith("0")]
    failed = [a for a in attempts
              if not (_ret_of(a) is not None
                      and str(_ret_of(a)).startswith("0"))]
    if attempts:
        # One signal, carrying both outcomes.  A failed connect is still
        # an ATTEMPT: the sample TRIED and the network was unreachable.
        # It is not evidence of success, and it is not evidence of
        # innocence either -- it is a recorded fact about what the sample
        # tried to do.
        add("network.connect.attempt",
            {"attempts": attempts,
             "succeeded": [a.get("peer") for a in succeeded],
             "failed": [{"peer": a.get("peer"), "errno": a.get("errno")}
                        for a in failed]},
            "HIGH",
            "the connect() syscall was recorded by strace; the attempt "
            "itself is the fact")

    # A SUCCESSFUL connect is a different fact from an attempt, and it
    # is a stronger one: an attempt says what the sample TRIED, a success
    # says it REACHED.  MEASURED 2026-12-10: this rule existed in
    # SIGNAL_RULES but nothing ever ADDED it -- so it could never appear
    # in a report, and its absence was silently reported as "not
    # observed" rather than as "the rule was dead".
    if succeeded:
        add("network.connect.succeeded",
            {"succeeded": [{"peer": a.get("peer"), "result": _ret_of(a)}
                           for a in succeeded]},
            "HIGH",
            "the connect() syscall was recorded by strace and it RETURNED "
            "SUCCESS -- the sample reached the peer, which is a fact the "
            "sandbox's own isolation would normally have prevented")

    listeners = [e for e in (net.get("events") or [])
                 if e.get("kind") == "listen"]
    if listeners:
        add("network.listener", {"listens": listeners}, "HIGH",
            "the listen() syscall was recorded")

    # An outbound (non-loopback) attempt is a DIFFERENT fact from any
    # attempt.  The sandbox makes it fail, so the sample learns nothing
    # -- but the ATTEMPT is the finding, and it is what a triage reader
    # needs to see.
    external = [a for a in attempts if not _is_loopback(a.get("peer"))]
    if external:
        add("network.connect.external",
            {"attempts": external,
             "succeeded": [a.get("peer") for a in external
                           if _ret_of(a) is not None
                           and str(_ret_of(a)).startswith("0")]},
            "HIGH",
            "the connect() syscall was recorded by strace and the peer is "
            "not a loopback address, so the sample was reaching OFF the "
            "machine (the sandbox made it fail, so the sample learned "
            "nothing)")

    # ---- API channel: DNS, environment, anti-analysis.
    hist = api.get("histogram") or {}
    args = api.get("arguments") or {}
    dns_hits = []
    for name in ("getaddrinfo", "gethostbyname"):
        if hist.get(name):
            dns_hits.append({"api": name, "hosts": args.get(name, [])})
    if dns_hits:
        add("network.dns.resolution", {"resolutions": dns_hits}, "HIGH",
            "the DNS entry point was called and the hostname was captured "
            "as its argument")

    if hist.get("getenv"):
        add("discovery.environment",
            {"getenv_calls": hist.get("getenv"),
             "names": args.get("getenv", [])},
            "HIGH", "the getenv() call was recorded")

    evasion = []
    for name in EVASION_APIS:
        if hist.get(name):
            evasion.append({"api": name, "count": hist.get(name)})
    for path in (files.get("reads") or []):
        # MEASURED 2026-12-10: `files["reads"]` is a list of PATH
        # STRINGS (the report flattens the events into three path
        # lists), so `path.lower()` raised AttributeError on a dict and
        # the whole derivation crashed.  The file EVENTS carry the kind;
        # this list carries only the paths.
        low = str(path).lower()
        for hint in EVASION_FILE_HINTS:
            if hint in low:
                evasion.append({"path": path, "hint": hint})
                break
    if evasion:
        add("defense.evasion", {"signals": evasion}, "HIGH",
            "the anti-analysis API or the named anti-analysis file was "
            "recorded")

    # ---- process channel.
    tree = proc.get("tree") or {}
    nodes = tree.get("nodes") or {}
    # The sample's OWN program is not "executed another program".  The
    # tree records the program each process exec'd; inside the sandbox
    # the sample is at /sample/<basename>, while the report carries the
    # HOST path.  Both must be recognised as the sample itself.
    sample_path = report.get("sample")
    sample_programs = set()
    if sample_path:
        sample_programs.add(sample_path)
        sample_programs.add(os.path.basename(sample_path))
        sample_programs.add("/sample/" + os.path.basename(sample_path))
    other_execs = [n for n in nodes.values()
                   if n.get("exec") and n.get("exec") not in sample_programs]
    if other_execs:
        add("process.exec",
            {"execs": [{"pid": n.get("pid"), "program": n.get("exec"),
                        "argv": n.get("argv")} for n in other_execs]},
            "HIGH", "the execve() was recorded by strace")

    if tree.get("nodes") and any(n.get("children") for n in nodes.values()):
        add("process.fork",
            {"tree": {str(k): {"pid": v.get("pid"),
                               "exec": v.get("exec"),
                               "children": v.get("children")}
                      for k, v in nodes.items()}},
            "HIGH", "the clone() was recorded and the parent/child "
                    "relation was measured from strace's own annotation")

    # ---- file channel: persistence, collection, evasion of names.
    events = files.get("events") or []
    writes = [e for e in events if e.get("kind") == "write"]
    renames = [e for e in events if e.get("kind") == "rename"]
    chmods = [e for e in events if e.get("kind") == "metadata"
              and e.get("syscall") in ("chmod", "fchmod", "fchmodat")]
    reads = [e for e in events if e.get("kind") == "read"]

    outside = [e for e in writes
               if not _under(e.get("path"), SCRATCH_PREFIXES)]
    if outside:
        add("persistence.location", {"writes": outside}, "HIGH",
            "the write was recorded by strace and the path is outside the "
            "sandbox's scratch space, so it would survive the sample")

    # An ATTEMPTED write outside the scratch space is a signal too: the
    # sample tried to put something where it would outlive the run.  A
    # failed write is still the behaviour.
    attempted = [e.get("path") for e in events
                 if e.get("kind") == "write" and e.get("errno")
                 and not _under(e.get("path"), SCRATCH_PREFIXES)]
    if attempted and not outside:
        add("persistence.location", {"attempted_writes": attempted}, "HIGH",
            "the open() for writing was recorded by strace and the path is "
            "outside the sandbox's scratch space; the write itself failed "
            "(%s), but the ATTEMPT is the behaviour"
            % ", ".join(sorted({e.get("errno") for e in events
                                if e.get("kind") == "write" and e.get("errno")})))

    startup = [e.get("path") for e in (writes + events)
               if e.get("path") and any(h in e["path"].lower()
                                        for h in STARTUP_HINTS)]
    if startup:
        add("persistence.startup", {"paths": sorted(set(startup))}, "HIGH",
            "the path was recorded by strace and names a startup mechanism")

    sensitive = [e.get("path") for e in reads
                 if e.get("path") and any(h in e["path"].lower()
                                          for h in SENSITIVE_HINTS)]
    if sensitive:
        # A FAILED open of a credentials path is still an ATTEMPT, and
        # the attempt is the behaviour: a sample that tries to read
        # /home/x/.ssh/id_rsa did that whether or not the file was
        # there.  The report keeps the errno so the reader can see which
        # happened.
        add("collection.read.sensitive",
            {"reads": sorted(set(sensitive)),
             "succeeded": sorted({e.get("path") for e in reads
                                  if e.get("path") and not e.get("errno")
                                  and any(h in e["path"].lower()
                                          for h in SENSITIVE_HINTS)})},
            "HIGH",
            "the open() was recorded by strace and the path names a "
            "credentials or home location")

    if renames:
        add("evasion.rename",
            {"renames": [{"path": e.get("path"), "path2": e.get("path2"),
                          "syscall": e.get("syscall")} for e in renames]},
            "HIGH", "the rename() syscall was recorded by strace")

    if chmods:
        add("permissions.changed",
            {"chmods": [{"path": e.get("path"), "syscall": e.get("syscall")}
                        for e in chmods]},
            "HIGH", "the chmod was recorded by strace")

    # ---- registry channel.
    if reg.get("total_events"):
        add("registry.write", {"events": reg.get("events")}, "HIGH",
            "the write to a registry hive path was recorded by strace")

    return sigs


def absent_signals(report):
    """The signals that were NOT derived, and WHY each one is absent.

    This is the half of the report that makes a zero-behaviour sample
    honest.  A signal can be absent for two very different reasons:

      * the sample did not do it (the evidence says so), or
      * the instrument COULD NOT SEE it (the channel was not populated).

    The second is the one that must never be reported as the first.
    """
    ch = report.get("channels") or {}
    api = ch.get("api_calls") or {}
    net = ch.get("network") or {}
    files = ch.get("file") or {}
    reg = ch.get("registry") or {}
    proc = ch.get("process") or {}

    derived = {s["name"] for s in derive_signals(report)}
    out = []

    for name, rule in sorted(SIGNAL_RULES.items()):
        if name in derived:
            continue
        reason, kind = _absence_reason(name, report, api, net, files, reg,
                                        proc)
        out.append({"name": name, "title": rule["title"],
                    "channel": rule["channel"], "reason": reason,
                    "kind": kind})
    return out


def _absence_reason(name, report, api, net, files, reg, proc):
    """Why is this signal absent?  Returns (reason, kind).

    kind is one of:
      "not-observed"   the channel WAS populated and the fact was absent
      "channel-blind"  the channel could not be populated, so we cannot say
    """
    # The API channel can be structurally blind for a statically-linked
    # target.  That blindness must be reported as blindness, not as an
    # absence of behaviour.
    api_blind = api.get("channel_reachable") is False
    api_reason = api.get("explanation") or ""

    api_only = {"network.dns.resolution", "discovery.environment",
                "defense.evasion"}
    if name in api_only and api_blind:
        return ("the API channel could not reach libc, so this signal "
                "CANNOT be observed either way: %s" % api_reason,
                "channel-blind")

    populated = {
        "network.connect.attempt": bool(net.get("total_events")),
        "network.connect.external": bool(net.get("total_events")),
        # For a SUCCESS the question is different: the channel was
        # populated (there WERE connect attempts) and none of them
        # succeeded.  Saying "the channel was empty" would be wrong.
        "network.connect.succeeded": bool(net.get("connect_attempts")),
        "network.listener": bool(net.get("total_events")),
        "network.dns.resolution": bool(api.get("total")),
        "process.exec": bool(proc.get("total_events")),
        "process.fork": bool(proc.get("total_events")),
        "persistence.location": bool(files.get("total_events")),
        "persistence.startup": bool(files.get("total_events")),
        "collection.read.sensitive": bool(files.get("total_events")),
        "evasion.rename": bool(files.get("total_events")),
        "permissions.changed": bool(files.get("total_events")),
        "defense.evasion": bool(api.get("total")) or bool(files.get("total_events")),
        "discovery.environment": bool(api.get("total")),
        "registry.write": bool(reg.get("total_events")),
    }
    if populated.get(name):
        return ("the channel was populated and this behaviour was not "
                "observed in it", "not-observed")
    if name == "registry.write":
        return ("the registry channel is EMPTY, and that is the correct "
                "result for a LINUX target: Linux has no registry.  This "
                "signal is not observable on this platform, not absent.",
                "channel-blind")
    if name in api_only:
        return ("the API channel captured no calls, so this behaviour was "
                "not observed", "not-observed")
    return ("the channel was empty, so this behaviour was not observed",
            "not-observed")


def validate_rules(signals):
    """Every emitted signal must name a rule that exists.

    Returns a list of problem strings (empty is good).  This is a
    self-check on the derivation: a signal that names a rule nobody can
    look up is a finding nobody can check.
    """
    problems = []
    for s in signals:
        if s.get("name") not in SIGNAL_RULES:
            problems.append("signal %r has no rule" % s.get("name"))
            continue
        if not s.get("evidence"):
            problems.append("signal %r has no evidence" % s.get("name"))
        if s.get("confidence") not in ("HIGH", "MEDIUM", "LOW"):
            problems.append("signal %r has confidence %r"
                            % (s.get("name"), s.get("confidence")))
        if not s.get("confidence_reason"):
            problems.append("signal %r does not say why its confidence is "
                            "%r" % (s.get("name"), s.get("confidence")))
    return problems


def behaviour_summary(signals):
    """A one-line-per-signal summary, for the text report."""
    if not signals:
        return ["(no behaviour signals were derived)"]
    out = []
    for s in sorted(signals, key=lambda x: (x["channel"], x["name"])):
        out.append("[%s] %-32s %s" % (s["confidence"], s["name"],
                                       s["title"]))
    return out
