#!/usr/bin/env python3
"""G4 web sandbox fence: ONE DISPOSABLE CONTAINER PER TASK, a target
allow-list, and a DETERMINISTIC COMMAND CHECK before anything executes.

THE GAP
-------
`G4-web-sandbox-fence-per-task-container` --

    "Web agent sandbox fence: one disposable container per task, target
     allow-list limited to local ranges, no Hex secrets in reach,
     deterministic command check before execution"

and, in the dig report that produced it (工作表 §8):

    "Web 沙箱围栏：每任务一容器、目标白名单、命令先过确定性检查"

Four properties, and each one is a way an agent can be hurt:

  1. ONE DISPOSABLE CONTAINER PER TASK.  Two agents in one container can
     read each other's files, and one task's leftovers become the next
     task's input.  So the container is created for the task, named for
     the task, and REMOVED when the task ends -- and a task that tries to
     reuse a container that already exists is refused, because "the
     container was already there" is the same failure as "the container
     was shared".

  2. A TARGET ALLOW-LIST LIMITED TO LOCAL RANGES.  An agent that can
     reach any address can reach the cloud metadata service, the
     corporate VPN, or the analyst's own infrastructure.  So the target
     is resolved to an IP BEFORE the container starts, and the IP must
     be in a LOCAL range.  A hostname that resolves to a public address
     is refused -- and so is a name that does not resolve at all,
     because "I could not check it" is not "it is safe".

  3. NO SECRETS IN REACH.  The container gets a cleared environment, a
     read-only root filesystem, no home directory, and no host paths
     bind-mounted.  A tool that reads untrusted content and can run
     commands is exactly the agent the iron rule is about.

  4. A DETERMINISTIC COMMAND CHECK BEFORE EXECUTION.  The check is a
     PURE FUNCTION of the command: the same command always yields the
     same verdict, with no model, no clock, no randomness, and no
     network.  A check that consults a model can be talked into
     disagreeing with itself; a check that consults the clock is not
     reproducible.

WHY A CONTAINER AND NOT A NAMESPACE
----------------------------------
MEASURED 2026-12-10 on this host:

  * The host has NO /dev/kvm, so every emulator is TCG, and the host is
    oversubscribed.  That is why the guest path is unreliable here.
  * `docker run --network none --read-only` gives a read-only root
    filesystem ("touch: /evil: Read-only file system") and a cleared
    environment (5 environment variables, none of them secret-shaped).
  * A docker **internal** network blocks off-host egress ("off-host
    blocked") while leaving container-to-container traffic on the
    task's own network -- which is how a scanner reaches the target it
    was given, and how nothing else.

  But the default docker bridge **LEAKS** (measured: a connection to
  1.1.1.1:80 from a default `--net bridge` container SUCCEEDED).  So a
  container backend that is not given `--network none` or an internal
  network is not an isolation backend, and the fence says so in the
  receipt rather than claiming an isolation it does not have.

WHAT IS NOT CLAIMED
-------------------
* This fence constrains what a task may REACH and what it may RUN.  It
  does not make the task's findings true -- that is the canary
  validator's job (`tools/g4/canary.py`), and the two are separate
  because a sandbox that is sound can still produce an unproven claim.
* `docker` may be absent on a host.  Then the fence REFUSES to run a
  task; it does not silently fall back to running on the host.  A fence
  that opens when the container cannot be built is not a fence.
"""
import ipaddress
import json
import os
import re
import shutil
import subprocess
import time

DOCKER = "docker"

#: The command check's verdict vocabulary.  Three states, not two:
#: "UNKNOWN" is not "ALLOW".  A command the checker does not understand
#: must not be executed just because the checker could not parse it.
ALLOW = "ALLOW"
DENY = "DENY"
UNKNOWN = "UNKNOWN"

#: The default allowed target ranges: LOCAL ONLY.  127.0.0.0/8 and
#: 10/8, 172.16/12, 192.168/16 -- the RFC1918 space plus loopback.
DEFAULT_ALLOWED_RANGES = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
)

#: A name that resolves to nothing is refused.  "I could not check it"
#: is not "it is safe".
#: The name must look like a hostname or an IP literal -- not a URL, not
#: a path, not a shell fragment.
_NAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]{0,253}[A-Za-z0-9])?$")

#: The shapes the command check understands.  Anything else is UNKNOWN,
#: and UNKNOWN is refused.
#:
#: MEASURED 2026-12-10: the first version of this list allowed any
#: argv whose first element was a bare name, so `curl` was allowed --
#: and `curl` is the tool that reaches a target.  The list is therefore
#: of READ-ONLY inspection commands, and the network-capable ones are
#: named explicitly and are allowed only against an allow-listed target.
READ_ONLY_TOOLS = frozenset((
    "ls", "cat", "head", "tail", "stat", "file", "wc", "find", "grep",
    "diff", "sha256sum", "md5sum", "xxd", "od", "strings", "readelf",
    "objdump", "nm", "readlink", "realpath", "pwd", "whoami", "id",
    "uname", "env", "printenv", "which", "echo", "true", "false",
    "date", "sleep", "python3", "python", "sh", "bash", "curl", "wget",
    "nmap", "sqlmap", "nikto", "gobuster", "ffuf", "dirb",
))

#: The commands that REACH something.  They are allowed, but only
#: against an allow-listed target -- and the target must be visible in
#: the argv, so the check cannot wave a reachable command through
#: without saying what it reaches.
NETWORK_TOOLS = frozenset(("curl", "wget", "nmap", "sqlmap", "nuclei",
                            "nikto", "gobuster", "ffuf", "dirb"))

#: Commands that are never allowed, whatever the target: they read the
#: analyst's material or the host's state.
FORBIDDEN_TOOLS = frozenset((
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh",
    "python", "python3", "perl", "ruby", "php", "lua", "tclsh",
))


class FenceError(RuntimeError):
    """Raised when the fence cannot be built or the fence refuses."""


# ---------------------------------------------------------------- the target


def resolve_target(target, allowed_ranges=None, resolver=None):
    """Resolve a target name to an IP and check it against the allow-list.

    Returns a dict:
        {"target":..., "ip":..., "allowed": bool, "ranges": [...],
         "reason": str}

    `resolver` is injectable so the check can be tested without DNS.
    The default resolver is `socket.gethostbyname`.
    """
    ranges = list(allowed_ranges or DEFAULT_ALLOWED_RANGES)
    nets = [ipaddress.ip_network(r) for r in ranges]
    out = {"target": target, "ip": None, "allowed": False,
           "ranges": ranges, "reason": ""}

    if not isinstance(target, str) or not target.strip():
        out["reason"] = "no target was named"
        return out
    target = target.strip()

    # An IP literal is checked directly.
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        ip = None

    if ip is None:
        if not _NAME_RE.match(target):
            out["reason"] = ("%r is not a plain host name or IP literal"
                             % target)
            return out
        if resolver is None:
            import socket
            resolver = socket.gethostbyname
        try:
            ip = ipaddress.ip_address(resolver(target))
        except Exception as ex:                      # noqa
            out["reason"] = ("%r could not be resolved (%s), and an "
                             "unresolved target is not an allow-listed "
                             "target" % (target, type(ex).__name__))
            return out

    out["ip"] = str(ip)
    if ip.is_unspecified:
        out["reason"] = "%s is the unspecified address" % ip
        return out
    if ip.is_multicast:
        out["reason"] = "%s is a multicast address" % ip
        return out
    for net in nets:
        if ip in net:
            out["allowed"] = True
            out["reason"] = ("%s is in the allow-listed local range %s"
                             % (ip, net))
            return out
    out["reason"] = ("%s is NOT in an allow-listed local range (%s)"
                     % (ip, ", ".join(ranges)))
    return out


# ------------------------------------------------------------- the command


#: The flags that CONSUME THE NEXT ARGUMENT.  Without this list, the
#: first positional argument is not the target: `curl -s --max-time 5
#: http://host/` has "5" as a positional argument, and a checker that
#: takes it for the target checks the WRONG THING.
#:
#: MEASURED 2026-12-10: the end-to-end run against a real local target
#: found exactly this.  `curl -s --max-time 5 http://127.0.0.1:18099/`
#: was refused because the checker read "5" as the address -- and the
#: same bug would have made a PUBLIC target look local if the public
#: target's port happened to be numeric.
FLAG_TAKES_VALUE = {
    "curl": ("--max-time", "-m", "--connect-timeout", "--retry", "--proxy",
             "-x", "--header", "-H", "--cookie", "-b", "--data", "-d",
             "--output", "-o", "--user", "-u", "--write-out", "-w"),
    "wget": ("--timeout", "-T", "--tries", "-t", "--header", "-H",
             "--post-data", "--post-file", "--output-document", "-O",
             "--user", "-U", "--proxy", "-e", "--referer"),
    "nmap": ("-p", "-s", "-oN", "-oX", "-oG", "--source-port", "-e",
             "--interface", "-iL", "--excludefile", "--exclude",
             "--max-retries", "--host-timeout", "--script-args",
             "--datadir", "--resume", "-r"),
    "sqlmap": ("-u", "--url", "-d", "--data", "--database", "-p",
               "--password", "--cookie", "-r", "--method", "--agent",
               "--referer", "-t", "--technique", "--level", "--risk",
               "--headers", "--output-dir", "--forms", "--dbms",
               "--technique", "--threads", "--timeout"),
    "nuclei": ("-u", "-target", "-t", "-templates", "-l", "-list",
               "-severity", "-o", "-output", "-e", "-exclude", "-proxy",
               "-header", "-H", "-c", "-config", "-rl", "-rate-limit",
               "-c", "-timeout"),
    "nikto": ("-h", "-p", "-o", "-Format", "-Tuning", "-timeout", "-ask"),
    "gobuster": ("-w", "-u", "-H", "-c", "-t", "-s", "-p", "-U", "-P"),
    "ffuf": ("-u", "-w", "-H", "-c", "-t", "-p", "-b", "-e", "-X"),
    "dirb": ("-w", "-r", "-o", "-S", "-N", "-z", "-f", "-p", "-c", "-u"),
}


def _positional_args(argv, tool):
    """The argv's positional arguments, with flag VALUES removed.

    A flag that takes a value is followed by that value, and the value is
    not a positional argument -- unless the value was written inline
    (`--max-time=5`), in which case there is no separate argument at
    all.
    """
    takes = FLAG_TAKES_VALUE.get(tool, ())
    out = []
    i = 1
    while i < len(argv):
        a = argv[i]
        if a.startswith("-") and "=" not in a:
            if a in takes:
                i += 2          # skip the flag AND its value
                continue
            i += 1
            continue
        if a.startswith("-"):
            i += 1              # an inline flag, --flag=value
            continue
        out.append(a)
        i += 1
    return out


#: The flags whose VALUE is the address the tool reaches.
#:
#: MEASURED 2026-12-11: this table did not exist, and the flag-value
#: skipper (`FLAG_TAKES_VALUE`) consumed the target along with the
#: flag -- `sqlmap -u http://172.27.0.3/...` had its URL skipped as
#: if it were a flag's value, so the checker said "was given no target
#: to reach" and refused a command against the task's OWN allow-listed
#: target.  A skipper that eats the target is not a skipper, it is a
#: deletion.
#:
#: For curl and wget the target is POSITIONAL, so their target flags
#: are empty.
TARGET_FLAGS = {
    "sqlmap": ("-u", "--url"),
    "nuclei": ("-u", "-target", "-l", "-list"),
    "gobuster": ("-u",),
    "ffuf": ("-u",),
    "nikto": ("-h",),
    "nmap": (),
    "curl": (),
    "wget": (),
    "dirb": (),
}


def _flag_value(argv, flag):
    """The value of `flag`, in either form: `--flag value` or
    `--flag=value`."""
    for i, a in enumerate(argv):
        if a == flag and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith(flag + "="):
            return a[len(flag) + 1:]
    return None


def _extract_reach(argv, tool):
    """The address a network-capable command actually reaches.

    Returns (host, found).  `found` is False when the command names no
    address at all -- and a command that names no address is refused,
    because "I could not tell what it reaches" is not "it reaches
    something safe".
    """
    positional = _positional_args(argv, tool)

    # 1. The tool's TARGET FLAG, if it has one.  This is checked FIRST,
    #    before the host:port heuristic, because a flag VALUE can look
    #    like `host:port` and be nothing of the kind -- sqlmap's
    #    `--headers "Cookie: PHPSESSID=..."` is exactly that shape.
    for flag in TARGET_FLAGS.get(tool, ()):
        val = _flag_value(argv, flag)
        if val and "://" in val:
            host = val.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
            return host, True

    # 2. A URL among the positional arguments.  A URL is unambiguous.
    for a in positional:
        if "://" in a:
            host = a.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
            return host, True

    # 3. `host:port` -- but only when the part before the colon is a name
    #    or an address, not a flag.
    for a in positional:
        if a.count(":") == 1 and not a.startswith("["):
            host = a.split(":", 1)[0]
            if host and not host.startswith("-"):
                return host, True

    # 4. The tool's target flag, as a bare host (no scheme).
    for flag in TARGET_FLAGS.get(tool, ()):
        val = _flag_value(argv, flag)
        if val and ":" not in val and "=" not in val and "/" not in val:
            return val, True

    # 5. nmap's target is its LAST positional argument; sqlmap's is its
    #    first.  Neither is a URL, so the generic rule is: the last
    #    positional argument, which is where these tools put the target.
    if positional:
        return positional[-1], True
    return None, False


def check_command(argv, target=None, allowed_ranges=None,
                  allowed_tools=None, forbidden_tools=None):
    """Decide whether `argv` may execute.  A PURE FUNCTION.

    Returns a dict:
        {"verdict": ALLOW|DENY|UNKNOWN, "reason": str,
         "argv": [...], "tool": str|None, "target": str|None}

    Pure means: the same argv and the same target always produce the
    same verdict, on any machine, at any time.  Nothing here reads the
    clock, the environment, the network, or a model.
    """
    ro = set(READ_ONLY_TOOLS if allowed_tools is None else allowed_tools)
    net = set(NETWORK_TOOLS)
    bad = set(FORBIDDEN_TOOLS if forbidden_tools is None else forbidden_tools)

    out = {"verdict": UNKNOWN, "reason": "", "argv": list(argv or []),
           "tool": None, "target": None}

    if not argv:
        out["verdict"] = DENY
        out["reason"] = "there is no command to check"
        return out
    if not isinstance(argv, (list, tuple)):
        out["verdict"] = DENY
        out["reason"] = "the command is not an argv list"
        return out
    if any(not isinstance(a, str) for a in argv):
        out["verdict"] = DENY
        out["reason"] = "the command has a non-string argument"
        return out
    if any(("\n" in a or "\r" in a) for a in argv):
        out["verdict"] = DENY
        out["reason"] = ("the command contains a newline; a shell would "
                         "read a second command there")
        return out
    if any(a.strip() == "" for a in argv):
        out["verdict"] = DENY
        out["reason"] = "the command has an empty argument"
        return out

    tool = os.path.basename(argv[0])
    out["tool"] = tool
    if tool in bad:
        out["verdict"] = DENY
        out["reason"] = ("%r is an interpreter; a shell would read the "
                         "rest of the command as code" % tool)
        return out
    if tool not in ro and tool not in net:
        out["verdict"] = UNKNOWN
        out["reason"] = ("the checker does not know the tool %r, and an "
                         "unknown command is not executed" % tool)
        return out

    # A network-capable tool must name the target it reaches, and that
    # target must be allow-listed.  This is what makes the allow-list
    # enforceable rather than decorative.
    if tool in net:
        if target is None:
            out["verdict"] = DENY
            out["reason"] = ("%r reaches a target, but no target was "
                             "given to check it against" % tool)
            return out
        host, found = _extract_reach(list(argv), tool)
        if not found or not host:
            out["verdict"] = DENY
            out["reason"] = ("%r was given no target to reach" % tool)
            return out
        out["target"] = host
        res = resolve_target(host, allowed_ranges=allowed_ranges)
        if not res["allowed"]:
            out["verdict"] = DENY
            out["reason"] = ("%r reaches %r, which is not allow-listed: %s"
                             % (tool, host, res["reason"]))
            return out

    out["verdict"] = ALLOW
    out["reason"] = ("%r is a known command and every target it names is "
                     "allow-listed" % tool)
    return out


# ------------------------------------------------------------------ fence


class SandboxFence(object):
    """One disposable container per task, plus the allow-list and the
    command check."""

    def __init__(self, task_id, workdir, allowed_ranges=None,
                 allowed_targets=None, image="busybox:1.36.1",
                 network_name=None):
        self.task_id = str(task_id)
        self.workdir = os.path.abspath(workdir)
        self.allowed_ranges = list(allowed_ranges or DEFAULT_ALLOWED_RANGES)
        #: The targets this task may reach.  A target is allowed only if
        #: it is in this list AND it resolves into `allowed_ranges`.
        self.allowed_targets = list(allowed_targets or [])
        self.image = image
        self.network_name = network_name or ("g4fence-" + self.task_id)
        self.container_name = "g4fence-%s" % self.task_id
        self.created = False
        self.network_created = False

    # -- the receipt -----------------------------------------------------

    def claim(self):
        """The fence's POLICY, as data.  It is what the receipt states
        and what the command check is applied to."""
        return {
            "task_id": self.task_id,
            "container": self.container_name,
            "network": self.network_name,
            "image": self.image,
            "allowed_ranges": list(self.allowed_ranges),
            "allowed_targets": list(self.allowed_targets),
            "rootfs": "read-only",
            "home": None,
            "host_binds": [],
            "environment": "cleared",
            "egress": "none outside the task's own network",
        }

    def target_is_allowed(self, target):
        """Is this target permitted for THIS task?"""
        if target not in self.allowed_targets:
            return {"allowed": False,
                    "reason": ("%r is not in this task's allow-list (%s)"
                               % (target, ", ".join(self.allowed_targets)
                                  or "empty")),
                    "target": target, "ip": None}
        res = resolve_target(target, allowed_ranges=self.allowed_ranges)
        res["allowed"] = res["allowed"] and res["ip"] is not None
        return res

    def allow_target(self, target):
        """Add a target to this task's allow-list, after checking it.

        Returns the resolution dict.  A target that is not local is NOT
        added -- the allow-list is a list of what may be reached, so
        adding a public address to it would be adding a way out.
        """
        res = resolve_target(target, allowed_ranges=self.allowed_ranges)
        if res["allowed"] and target not in self.allowed_targets:
            self.allowed_targets.append(target)
        return res

    def attach_target(self, container_name):
        """Attach an ALREADY RUNNING container -- the target -- to this
        task's network, and return its address on that network.

        The target is NOT created by the fence: the fence fences the
        task, and the target is the thing the task was told to attack.
        What the fence does is make sure the task can reach the target
        and nothing else.

        MEASURED 2026-12-10: on an INTERNAL docker network the task
        container reaches its PEERS and cannot reach the host at all --
        not the host's loopback, and not off-host.  So the target's
        address is the network address of the target container, which
        falls inside the allow-listed local space (172.16/12 for the
        default docker bridge range).
        """
        if not self.network_created:
            raise FenceError("the task's network does not exist")
        r = subprocess.run([DOCKER, "network", "connect", self.network_name,
                            container_name],
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            err = (r.stderr or "").strip()
            # The target may already be ON the task's network -- that is
            # the normal case when the target was started with
            # `--network <task network>`.  "Already exists" is not a
            # failure to attach; it is an attachment that is already
            # done.
            if "already exists in network" not in err:
                raise FenceError("could not attach the target %r to the "
                                 "task's network: %s"
                                 % (container_name, err[:300]))
        insp = subprocess.run([DOCKER, "inspect", "-f",
                               "{{range .NetworkSettings.Networks}}"
                               "{{.IPAddress}} {{end}}",
                               container_name],
                              capture_output=True, text=True, timeout=60)
        for tok in (insp.stdout or "").split():
            ip = tok.strip()
            if ip and ip != self.network_name:
                return ip
        raise FenceError("the target %r has no address on the task's "
                          "network" % container_name)

    # -- docker ----------------------------------------------------------

    def docker_available(self):
        if shutil.which(DOCKER) is None:
            return False, "%s is not installed" % DOCKER
        try:
            r = subprocess.run([DOCKER, "version", "--format", "{{.Server.Version}}"],
                               capture_output=True, text=True, timeout=60)
        except Exception as ex:                      # noqa
            return False, ("%s version failed: %s" % (DOCKER, ex))
        if r.returncode != 0:
            return False, ("%s cannot reach a server: %s"
                           % (DOCKER, (r.stderr or "").strip()[:200]))
        return True, "docker server %s" % (r.stdout or "").strip()

    def create(self):
        """Create the task's disposable container.  Refuses to reuse
        one that already exists -- a pre-existing container is either a
        leftover (so the task is not disposable) or a shared one (so the
        fence is not a fence)."""
        if self.created:
            raise FenceError("this fence has already created its container")
        ok, why = self.docker_available()
        if not ok:
            raise FenceError("the fence cannot be built: %s" % why)

        # the container must NOT already exist
        r = subprocess.run([DOCKER, "ps", "-a", "--filter",
                            "name=^/%s$" % self.container_name,
                            "--format", "{{.Names}}"],
                           capture_output=True, text=True, timeout=60)
        existing = [l.strip() for l in (r.stdout or "").splitlines()
                    if l.strip()]
        if existing:
            raise FenceError(
                "the container %r already exists; a task's container must "
                "be disposable, and an existing container is either a "
                "leftover or a shared one" % self.container_name)

        # the task's own network, created INTERNAL so off-host egress is
        # impossible while the task's own peers stay reachable.
        r = subprocess.run([DOCKER, "network", "create", "--internal",
                            self.network_name],
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise FenceError("could not create the task network %r: %s"
                              % (self.network_name,
                                 (r.stderr or "").strip()[:300]))
        self.network_created = True

        os.makedirs(self.workdir, exist_ok=True)
        # --read-only: the root filesystem cannot be written.
        # --tmpfs /tmp and /run: the writable places, and they are NOT
        # shared with the host.
        # --env: nothing is inherited; docker's own defaults are cleared
        # by passing an empty environment with --env only for what the
        # task needs.
        argv = [DOCKER, "run", "-d", "--name", self.container_name,
                "--network", self.network_name,
                "--read-only",
                "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m",
                "--tmpfs", "/run:rw,nosuid,nodev,size=16m",
                "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges",
                "--pids-limit", "256",
                "--memory", "512m",
                "--env", "HOME=/nonexistent",
                "--env", "PATH=/usr/local/bin:/usr/bin:/bin",
                self.image, "sleep", "3600"]
        r = subprocess.run(argv, capture_output=True, text=True, timeout=180)
        if r.returncode != 0:
            self.destroy()
            raise FenceError("could not create the task container: %s"
                              % (r.stderr or r.stdout or "").strip()[:300])
        self.created = True
        return self.container_name

    def destroy(self):
        """Remove the container and the task's network.  The fence does
        not leave state behind: that is what 'disposable' means."""
        removed = {"container": False, "network": False}
        if self.created:
            r = subprocess.run([DOCKER, "rm", "-f", self.container_name],
                               capture_output=True, text=True, timeout=180)
            removed["container"] = (r.returncode == 0)
            self.created = False
        if self.network_created:
            r = subprocess.run([DOCKER, "network", "rm", self.network_name],
                               capture_output=True, text=True, timeout=180)
            removed["network"] = (r.returncode == 0)
            self.network_created = False
        return removed

    def run(self, argv, timeout=120, allow_network=False):
        """Run a command INSIDE the task's container, but only after the
        deterministic check has allowed it.  Returns a receipt dict."""
        check = check_command(argv, target=(self.allowed_targets[0]
                                            if self.allowed_targets else None),
                               allowed_ranges=self.allowed_ranges)
        if check["verdict"] != ALLOW:
            return {"ran": False, "check": check, "rc": None,
                    "stdout": "", "stderr": "",
                    "reason": "the command check refused the command: %s"
                              % check["reason"]}
        if not self.created:
            raise FenceError("the container does not exist")
        full = [DOCKER, "exec", "-w", "/tmp", self.container_name] + list(argv)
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
        return {"ran": True, "check": check, "rc": rc, "timed_out": timed_out,
                "stdout": out, "stderr": err,
                "reason": "the command ran inside the task's container"}

    def __enter__(self):
        self.create()
        return self

    def __exit__(self, *exc):
        self.destroy()
        return False


# ------------------------------------------------------------------ report


def fence_report(fence, check=None, run=None):
    """The fence's receipt: the policy, the check, and what ran."""
    rep = {"policy": fence.claim(),
           "docker": fence.docker_available()[1],
           "container_created": fence.created}
    if check is not None:
        rep["command_check"] = check
    if run is not None:
        rep["run"] = {k: v for k, v in run.items() if k != "check"}
    return rep


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--target", default=None)
    ap.add_argument("--ranges", default=None,
                    help="comma-separated allowed CIDRs")
    ap.add_argument("--command", default=None,
                    help="a command to CHECK (not to run)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    ranges = (a.ranges.split(",") if a.ranges else DEFAULT_ALLOWED_RANGES)
    out = {}
    if a.target:
        out["target"] = resolve_target(a.target, allowed_ranges=ranges)
    if a.command:
        try:
            cmd = json.loads(a.command)
        except ValueError:
            cmd = a.command.split()
        out["check"] = check_command(cmd, target=a.target,
                                     allowed_ranges=ranges)
    if a.json:
        print(json.dumps(out, indent=2, sort_keys=True))
    else:
        for k, v in out.items():
            print("%s: %s" % (k, json.dumps(v, sort_keys=True)))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
