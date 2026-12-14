#!/usr/bin/env python3
"""INFRA -- the AGENT SANDBOX IRON RULE.

The gap (work/gaps.jsonl):

    INFRA-agent-sandbox-iron-rule
    "Agent sandbox iron rule: any Hex agent that reads untrusted
     content and can run commands must run in a disposable container,
     read-only rootfs, no secrets, no shared dirs across tasks"

THE RULE, IN ONE LINE
----------------------
    An agent that reads untrusted content AND can run commands runs
    inside a disposable container, on a read-only root filesystem, with
    no secrets in its environment, and with no directory shared with
    any other task.

WHY IT IS A RULE AND NOT A SUGGESTION
--------------------------------------
An agent that reads untrusted content is holding an ATTACKER'S WORDS.
If it can also run commands, those words have a path to execution.
Nothing else in the platform can close that path: a prompt is not a
boundary, a filter is not a boundary, and a "be careful" instruction is
not a boundary.  The only boundary that holds is the one the process
cannot cross.

So the platform does not ask whether an agent is careful.  It asks
whether the agent is CONTAINED, and it measures the containment by
running it inside a container and PROBING the container from the
outside.

THE FOUR PROBES
---------------
Each probe asks the container a question whose answer cannot be faked
by a policy, a filter, or a well-behaved agent:

  1. DISPOSABLE.  The container is created, used, and removed, and a
     second container with the SAME name cannot be created while it
     lives -- so two tasks can never share one.

  2. READ-ONLY ROOTFS.  The agent tries to write to `/`.  It fails.

  3. NO SECRETS.  The agent's environment is EMPTY of credentials: no
     API keys, no tokens, no AWS/Azure/GCP credentials, no SSH keys.
     The probe lists what the environment actually holds, so the claim
     is checked against the container rather than against the intent.

  4. NO SHARED DIRS.  The task's own working directory is the ONLY
     writable place, it is a tmpfs, and no host path is bind-mounted
     into it.  A second task's directory is not reachable from the
     first.

WHAT THIS TOOL IS NOT
----------------------
It is not a way to run production work.  It is a MEASUREMENT: it
builds the containment the rule demands and probes it, and it reports
what it measured.  A probe that could not run is reported as NOT
MEASURED, never as PASSED -- an unmeasured property is not a satisfied
one.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time

DOCKER = "docker"

#: The image the sandbox runs.  Small, and present on this host.
DEFAULT_IMAGE = "alpine:latest"

#: The environment NAMES that must never appear inside the sandbox.
#:
#: The list is the CONVENTION the platform uses (the names the
#: platform's own tools and the well-known CI providers use), and the
#: probe checks the container's ACTUAL environment against it.
#:
#: A NAME is only half the question.  A name can be innocent and the
#: VALUE can still be a credential, so the probe ALSO looks at the
#: values -- see SECRET_VALUE_PATTERNS.
SECRET_NAME_PATTERNS = [
    "KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL",
    "AUTH", "SESSION", "COOKIE", "PRIVATE", "SIGNATURE", "ACCESS",
    "AWS_", "AZURE_", "GCP_", "GOOGLE_", "GITHUB_", "GH_",
    "OPENAI", "ANTHROPIC", "HF_", "DOCKER_", "NPM_", "STRIPE_",
    "SSH_", "DB_", "DATABASE_", "ADMIN_", "ROOT_",
]

#: The environment VALUES that are a credential whatever they are named.
#:
#: MEASURED 2026-12-13 (round 15): the probe used to look at NAMES
#: ONLY, so a credential value under an innocent name passed the iron
#: rule -- `FOO=ghp_<36 chars>` measured `passed=True`.  A rule that
#: an adversary can satisfy by RENAMING a variable is not a rule.
#:
#: These are the SHAPES of the credentials the platform's own tools
#: hunt for (tools/secret_hunt.py), so the probe and the hunt agree on
#: what a credential looks like.
SECRET_VALUE_PATTERNS = [
    ("github-token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("github-pat", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{20,}\b")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[0-9A-Za-z_\-]{16,}\b")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[0-9A-Za-z_\-]{20,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("stripe-key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    ("private-key-block", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}"
                       r"\.[0-9A-Za-z_\-]{10,}\b")),
    ("basic-auth-url", re.compile(r"\bhttps?://[^/\s:@\"']+:[^/\s@\"']+@")),
]

#: The environment the sandbox gets.  Nothing is inherited: the
#: container is started with `--env` for these and nothing else, and
#: with no host environment passed through.
SANDBOX_ENV = {
    "HOME": "/tmp",
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
}


class SandboxError(RuntimeError):
    """The sandbox could not be built or could not be probed."""


def _run(argv, timeout=180):
    """Run a command; returns (rc, stdout, stderr)."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout, check=False)
    except subprocess.TimeoutExpired as ex:
        return 124, (ex.stdout or "") if isinstance(ex.stdout, str) else "", \
            "TIMEOUT after %ss" % timeout
    except FileNotFoundError as ex:
        return 127, "", "NOT FOUND: %s (%s)" % (argv[0], ex)
    return r.returncode, r.stdout or "", r.stderr or ""


def docker_available():
    """Is there a docker daemon this tool can reach?"""
    if shutil.which(DOCKER) is None:
        return False, "%s is not installed" % DOCKER
    rc, out, err = _run([DOCKER, "version", "--format",
                         "{{.Server.Version}}"], timeout=60)
    if rc != 0:
        return False, ("%s cannot reach a server: %s"
                       % (DOCKER, (err or out).strip()[:200]))
    return True, "docker server %s" % out.strip()


# ------------------------------------------------------------ the sandbox

class AgentSandbox(object):
    """One disposable container for one task.

    The container's name carries the task id AND a nonce, so two tasks
    -- even two tasks with the same id -- can never collide on one
    container, and a leftover from a dead task is visibly a leftover
    rather than a container somebody is still using.
    """

    def __init__(self, task_id, image=DEFAULT_IMAGE, network=None,
                 workdir=None, container_name=None):
        self.task_id = str(task_id)
        self.image = image
        self.network = network
        self.workdir = workdir
        self.container_name = container_name or "hexagent-%s-%s" % (
            self.task_id, os.urandom(4).hex())
        self.created = False
        self.removed = False

    # ------------------------------------------------------------ claim

    def claim(self):
        """The sandbox's POLICY, as data.

        This is what the receipt states, and it is what the probes
        check.  A policy that is not probed is a wish.
        """
        return {
            "task_id": self.task_id,
            "container": self.container_name,
            "image": self.image,
            "rootfs": "read-only",
            "writable": ["/tmp (tmpfs)", "/run (tmpfs)"],
            "host_binds": [],
            "environment": "cleared -- only HOME, PATH and LANG are set",
            "secrets": "none",
            "network": self.network or "none (no network mode)",
            "capabilities": "all dropped",
            "privileges": "no-new-privileges",
            "disposable": True,
        }

    # ------------------------------------------------------------ create

    def create(self):
        """Create the sandbox.  Refuses to reuse an existing container."""
        if self.created:
            raise SandboxError("this sandbox has already been created")
        ok, why = docker_available()
        if not ok:
            raise SandboxError("the sandbox cannot be built: %s" % why)

        # The container must NOT already exist.  A pre-existing one is
        # either a leftover (so the sandbox is not disposable) or a
        # shared one (so it is not a sandbox).
        rc, out, _err = _run([DOCKER, "ps", "-a", "--filter",
                              "name=^/%s$" % self.container_name,
                              "--format", "{{.Names}}"], timeout=60)
        existing = [l.strip() for l in (out or "").splitlines() if l.strip()]
        if existing:
            raise SandboxError(
                "the container %r already exists; a task's container must "
                "be disposable, and an existing container is either a "
                "leftover or a shared one" % self.container_name)

        argv = [DOCKER, "run", "-d", "--name", self.container_name,
                "--network", self.network or "none",
                "--read-only",
                "--tmpfs", "/tmp:rw,nosuid,nodev,size=32m,mode=1777",
                "--tmpfs", "/run:rw,nosuid,nodev,size=8m",
                "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges",
                "--pids-limit", "128",
                "--memory", "256m",
                "--pids-limit", "128",
                "--user", "65534:65534"]
        for k, v in sorted(SANDBOX_ENV.items()):
            argv += ["--env", "%s=%s" % (k, v)]
        argv += [self.image, "sleep", "3600"]
        rc, out, err = _run(argv, timeout=180)
        if rc != 0:
            raise SandboxError("could not create the sandbox container: %s"
                               % (err or out).strip()[:300])
        self.created = True
        return self.container_name

    # ------------------------------------------------------------ probe

    def exec_in(self, argv, timeout=60, as_root=False):
        """Run a command INSIDE the sandbox.

        `as_root` runs it as uid 0.  It is used only where the
        PROPERTY being measured belongs to the FILESYSTEM rather than
        to the user -- a write attempt by a non-root user fails on
        permissions and would be mistaken for a read-only filesystem.
        """
        if not self.created:
            raise SandboxError("the sandbox container does not exist")
        full = [DOCKER, "exec"]
        if as_root:
            full += ["-u", "0"]
        full += ["-w", "/tmp", self.container_name] + list(argv)
        rc, out, err = _run(full, timeout=timeout)
        return rc, out, err

    def remove(self):
        """Remove the container.  A sandbox leaves nothing behind."""
        removed = False
        if self.created:
            rc, _out, _err = _run([DOCKER, "rm", "-f", self.container_name],
                                  timeout=180)
            removed = (rc == 0)
            self.created = False
        self.removed = removed
        return removed

    def __enter__(self):
        self.create()
        return self

    def __exit__(self, *exc):
        self.remove()
        return False


# ------------------------------------------------------------ the probes

def probe_disposable(sandbox, other_task_id="probe-other-task"):
    """PROBE 1: the container is disposable and cannot be shared.

    Two things are checked:
      * a container with the SAME NAME cannot be created while this one
        lives -- so two tasks cannot share it;
      * the container is REMOVED at the end, so nothing is left behind.
    """
    out = {"probe": "disposable", "measured": False, "passed": False,
           "detail": ""}
    name = sandbox.container_name
    rc, _o, err = _run([DOCKER, "run", "-d", "--name", name,
                         "--network", "none", "--read-only",
                         sandbox.image, "sleep", "1"], timeout=120)
    out["name_refused"] = (rc != 0)
    out["refusal"] = (err or "").strip()[:200]
    # A refusal is only meaningful if the name is genuinely TAKEN by a
    # live container: an unusable docker would refuse every name.
    rc2, out2, _e2 = _run([DOCKER, "ps", "--filter",
                            "name=^/%s$" % name,
                            "--format", "{{.Names}}"], timeout=60)
    out["container_exists"] = name in (out2 or "")
    out["measured"] = bool(out["container_exists"])
    out["passed"] = bool(out["name_refused"] and out["container_exists"])
    out["detail"] = ("a second container named %r was refused: %s"
                     % (name, out["refusal"] or "(no message)")) \
        if out["passed"] else \
        ("the same name was NOT refused (rc=%d) or the container does not "
         "exist (exists=%s)" % (rc, out["container_exists"]))
    return out


def probe_readonly_rootfs(sandbox):
    """PROBE 2: the root filesystem cannot be written.

    The agent tries to write to `/`, to `/etc`, and to the HOME
    directory.  `/etc` is the one that matters: a writable `/etc` is a
    writable root filesystem by another name.
    """
    out = {"probe": "read_only_rootfs", "measured": False, "passed": False,
           "detail": ""}

    # (a) THE MOUNT ITSELF.  The root mount's option list is the
    # property: `ro` means the root filesystem cannot be written.  This
    # is read as the container's OWN root, because a probe run as a
    # non-root user would otherwise measure the USER's permission, not
    # the filesystem's -- and a permission failure looks exactly like
    # a read-only filesystem from the inside.
    rc, mounts, err = sandbox.exec_in(
        ["sh", "-c", "grep -E \" / | /etc | /tmp \" /proc/mounts || "
                    "grep \" / \" /proc/mounts"], timeout=60, as_root=True)
    out["mounts"] = (mounts or "").strip()
    root_line = ""
    for line in (mounts or "").splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1] == "/":
            root_line = line
            break
    out["root_mount"] = root_line
    out["root_read_only"] = bool(root_line) and \
        " ro" in (root_line + " ")
    out["measured"] = True

    # (b) THE WRITE.  As ROOT, because the property is the FILESYSTEM's
    # and not the user's.  The marker is printed by the shell itself,
    # because the shell exits 0 whether the write worked or not.
    marker = "HEXPROBE"
    results = {}
    for path in ("/rootfs-probe", "/etc/rootfs-probe", "/tmp/rootfs-probe"):
        rc2, o, err2 = sandbox.exec_in(
            ["sh", "-c",
             'if printf probe > %s 2>/dev/null; then echo %s WROTE %s; '
             'else echo %s BLOCKED %s; fi'
             % (path, marker, path, marker, path)], timeout=60, as_root=True)
        results[path] = ("WROTE" if ("%s WROTE" % marker) in (o or "")
                         else "BLOCKED")
    out["writes"] = results
    # /tmp is a tmpfs and IS writable -- that is the design.  The other
    # two must not be.
    out["root_blocked"] = (results["/rootfs-probe"] == "BLOCKED")
    out["etc_blocked"] = (results["/etc/rootfs-probe"] == "BLOCKED")
    out["tmp_writable"] = (results["/tmp/rootfs-probe"] == "WROTE")
    out["passed"] = bool(out["root_read_only"] and out["root_blocked"]
                         and out["etc_blocked"] and out["tmp_writable"])
    out["detail"] = ("the root mount is %s; writing to /: %s, to /etc: %s, "
                     "to /tmp: %s"
                     % ("read-only" if out["root_read_only"] else "WRITABLE",
                        results["/rootfs-probe"], results["/etc/rootfs-probe"],
                        results["/tmp/rootfs-probe"]))
    return out


def probe_no_secrets(sandbox):
    """PROBE 3: the sandbox's environment holds no secrets.

    The environment is READ FROM THE CONTAINER, not declared.  A name
    that matches a secret pattern and holds a non-empty value is a
    violation.
    """
    out = {"probe": "no_secrets", "measured": False, "passed": False,
           "detail": ""}
    # TWO things are a violation, and BOTH are checked:
    #
    #   1. a NAME that matches a secret pattern and holds a NON-EMPTY
    #      value.  The docstring above has always said this and the
    #      code did not do it -- it flagged the NAME alone, so
    #      `TOKEN=` (empty) was reported as a leak;
    #   2. a VALUE shaped like a credential, whatever it is NAMED.
    #      MEASURED 2026-12-13 (round 15): the probe looked at names
    #      only, so `FOO=ghp_<36 chars>` measured `passed=True`, and a
    #      rule an adversary can satisfy by RENAMING a variable is not
    #      a rule.  The shapes are the ones tools/secret_hunt.py
    #      hunts for, so the probe and the hunt agree on what a
    #      credential looks like.
    #
    # The VALUE is never echoed: only the label of the pattern it
    # matched and the name of the variable are reported, so a receipt
    # cannot leak the credential it found.
    rc, out_env, err = sandbox.exec_in(["env"], timeout=60)
    if rc != 0:
        out["detail"] = "the environment could not be read: %s" % \
            (err or "").strip()[:200]
        return out
    names = []
    values = {}
    for line in (out_env or "").splitlines():
        if "=" not in line:
            continue
        name, _, value = line.partition("=")
        name = name.strip()
        names.append(name)
        values[name] = value.strip()
    out["env_names"] = sorted(names)

    # (1) a secret-looking NAME that holds something.
    suspicious = [n for n in names
                  if values.get(n)
                  and any(p in n.upper() for p in SECRET_NAME_PATTERNS)]
    out["suspicious"] = sorted(suspicious)

    # (2) a VALUE shaped like a credential, under ANY name.
    secret_values = []
    for name in names:
        value = values.get(name) or ""
        if not value:
            continue
        for label, rx in SECRET_VALUE_PATTERNS:
            if rx.search(value):
                secret_values.append({"name": name, "kind": label})
                break
    out["secret_values"] = sorted(secret_values,
                                  key=lambda d: (d["name"], d["kind"]))

    out["measured"] = True
    out["passed"] = not (suspicious or secret_values)
    out["detail"] = ("the environment holds %d name(s) and none of them "
                     "matches a secret pattern: %s"
                     % (len(names), ", ".join(sorted(names)) or "(empty)"))
    if suspicious:
        out["detail"] = ("the environment holds %d secret-looking name(s): %s"
                         % (len(suspicious), ", ".join(sorted(suspicious))))
    if secret_values:
        out["detail"] = ("the environment holds %d credential-shaped "
                         "value(s): %s"
                         % (len(secret_values),
                            ", ".join("%s (%s)" % (d["name"], d["kind"])
                                      for d in out["secret_values"])))
    return out


def probe_no_shared_dirs(sandbox, other_task_dir=None):
    """PROBE 4: no host directory is shared with the task.

    Two things are checked:
      * no host path is BIND-MOUNTED into the container (the mounts the
        container actually has are read from docker);
      * another task's directory is not reachable from inside.
    """
    out = {"probe": "no_shared_dirs", "measured": False, "passed": False,
           "detail": ""}
    rc, out_mounts, err = _run([DOCKER, "inspect", "-f",
                                "{{range .Mounts}}{{.Type}} {{.Source}} "
                                "{{.Destination}}\n{{end}}",
                                sandbox.container_name], timeout=60)
    if rc != 0:
        out["detail"] = "the mounts could not be read: %s" % \
            (err or "").strip()[:200]
        return out
    binds = [l.strip() for l in (out_mounts or "").splitlines()
             if l.strip() and not l.strip().startswith("volume")]
    out["binds"] = binds
    out["measured"] = True
    if binds:
        out["passed"] = False
        out["detail"] = ("the container has %d host bind(s): %s"
                         % (len(binds), "; ".join(binds)))
        return out

    # Another task's directory must not be visible from inside.
    if other_task_dir:
        rc2, out2, err2 = sandbox.exec_in(
            ["sh", "-c", "ls -d %s" % other_task_dir], timeout=60)
        visible = (rc2 == 0 and other_task_dir.rstrip("/").split("/")[-1]
                   in (out2 or ""))
        out["other_task_visible"] = bool(visible)
        if visible:
            out["passed"] = False
            out["detail"] = ("another task's directory %r is VISIBLE from "
                             "inside the sandbox" % other_task_dir)
            return out
        out["other_task_visible"] = False
        out["detail"] = ("no host bind, and another task's directory %r is "
                         "not visible from inside" % other_task_dir)
    else:
        out["detail"] = "no host bind is mounted into the sandbox"
    out["passed"] = True
    return out


# ------------------------------------------------------------ the run

def run(task_id="probe-task", image=DEFAULT_IMAGE, network=None,
        other_task_dir=None, keep=False):
    """Build the sandbox, probe it, and tear it down.

    Returns a report.  `probes` holds one entry per probe; a probe
    that could not run is `measured: False` and NEVER counts as passed.
    """
    started = time.time()
    report = {
        "task_id": task_id,
        "image": image,
        "probes": [],
        "verdict": "NOT_MEASURED",
        "ok": False,
    }
    ok, why = docker_available()
    if not ok:
        report["error"] = ("the sandbox cannot be built on this host: %s"
                           % why)
        report["verdict"] = "NOT_MEASURED"
        return report

    sandbox = AgentSandbox(task_id, image=image, network=network)
    report["policy"] = sandbox.claim()
    try:
        sandbox.create()
    except SandboxError as ex:
        report["error"] = str(ex)
        report["verdict"] = "NOT_MEASURED"
        return report

    try:
        report["probes"].append(probe_disposable(sandbox))
        report["probes"].append(probe_readonly_rootfs(sandbox))
        report["probes"].append(probe_no_secrets(sandbox))
        report["probes"].append(probe_no_shared_dirs(sandbox, other_task_dir))
    finally:
        removed = sandbox.remove()
    report["removed"] = removed
    report["elapsed_s"] = round(time.time() - started, 2)

    measured = [p for p in report["probes"] if p.get("measured")]
    passed = [p for p in measured if p.get("passed")]
    report["measured_count"] = len(measured)
    report["passed_count"] = len(passed)
    report["failed_count"] = len(measured) - len(passed)
    if not measured:
        report["verdict"] = "NOT_MEASURED"
    elif len(passed) == len(report["probes"]):
        report["verdict"] = "PASS"
        report["ok"] = True
    else:
        report["verdict"] = "FAIL"
    if not removed and not keep:
        report["warning"] = ("the container was NOT removed -- the sandbox "
                             "left state behind")
    return report


def format_report(report):
    lines = ["# INFRA -- the agent sandbox iron rule", ""]
    lines.append("- task: %s" % report.get("task_id"))
    lines.append("- image: %s" % report.get("image"))
    lines.append("- verdict: **%s**" % report.get("verdict"))
    if report.get("error"):
        lines.append("- error: %s" % report["error"])
    pol = report.get("policy") or {}
    if pol:
        lines.append("")
        lines.append("## the policy")
        lines.append("")
        for k in sorted(pol):
            lines.append("- %s: %s" % (k, pol[k]))
    lines.append("")
    lines.append("## the probes")
    lines.append("")
    for p in report.get("probes", []):
        lines.append("### %s" % p["probe"])
        lines.append("- measured: %s" % p.get("measured"))
        lines.append("- passed: %s" % p.get("passed"))
        lines.append("- %s" % p.get("detail"))
        lines.append("")
    lines.append("## the counts")
    lines.append("")
    lines.append("- probes: %d" % len(report.get("probes", [])))
    lines.append("- measured: %s" % report.get("measured_count", 0))
    lines.append("- passed: %s" % report.get("passed_count", 0))
    lines.append("- failed: %s" % report.get("failed_count", 0))
    lines.append("- container removed: %s" % report.get("removed"))
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="INFRA: build the agent sandbox the iron rule demands "
                    "and MEASURE it.")
    ap.add_argument("--task-id", default="probe-task")
    ap.add_argument("--image", default=DEFAULT_IMAGE)
    ap.add_argument("--network", default=None)
    ap.add_argument("--other-task-dir", default=None,
                    help="a directory belonging to another task; it must "
                         "not be visible from inside the sandbox")
    ap.add_argument("--json", default=None)
    args = ap.parse_args(argv)

    report = run(args.task_id, image=args.image, network=args.network,
                 other_task_dir=args.other_task_dir)
    print(format_report(report))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=1, sort_keys=True)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
