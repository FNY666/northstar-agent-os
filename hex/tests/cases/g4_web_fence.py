#!/usr/bin/env python3
"""G4 -- the WEB SANDBOX FENCE: one disposable container per task, a
target allow-list limited to local ranges, no secrets in reach, and a
DETERMINISTIC command check before execution.

THE GAP
-------
`G4-web-sandbox-fence-per-task-container` --

    "Web agent sandbox fence: one disposable container per task, target
     allow-list limited to local ranges, no Hex secrets in reach,
     deterministic command check before execution"

WHAT IS ASSERTED, AND WHY EACH ASSERTION IS A FINDING
-----------------------------------------------------
1. THE TARGET ALLOW-LIST IS LOCAL AND IT IS ENFORCED.  A name that
   resolves to a PUBLIC address is refused.  A name that resolves to
   NOTHING is also refused -- "I could not check it" is not "it is
   safe", and an allow-list that treats an unresolvable name as
   permitted is an allow-list with a hole in it.

2. THE COMMAND CHECK IS DETERMINISTIC.  The same command against the
   same target yields the same verdict, always: no clock, no
   environment, no network, no model.  The test runs the check twice
   and requires identical output, and it requires that the check
   works with the environment STRIPPED -- because a check that reads
   the environment is a check whose verdict depends on what the agent
   happens to have been given.

3. THE CHECK REFUSES WHAT IT CANNOT UNDERSTAND.  An unknown tool is
   UNKNOWN, and UNKNOWN is not ALLOW.  An interpreter is DENIED
   outright, because a shell would read the rest of the argv as code.

4. A REACHING COMMAND MUST NAME AN ALLOW-LISTED TARGET.  `curl` is
   allowed -- but only against a local target.  This is what makes the
   allow-list enforceable rather than decorative: MEASURED 2026-12-10,
   the first version of the tool list allowed any bare tool name, so
   `curl` was allowed with no target at all.

5. THE CONTAINER IS DISPOSABLE.  The fence REFUSES to reuse a
   container that already exists, and it REMOVES the container and the
   task's network when the task ends.  The test runs a real container
   on this host and requires that it is gone afterwards.

6. NO SECRETS IN REACH.  The container's root filesystem is
   READ-ONLY, its environment carries no secret-shaped variable, and
   no host directory is bind-mounted into it.

THE TEETH
---------
Every control plants the specific mutation that the matching check
claims to catch, and runs it in a FRESH INTERPRETER whose import path
holds the mutated copy and not the real tree.  (MEASURED 2026-12-10:
reloading the module in-process re-executed the REAL file, so the
mutation was never exercised.)
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

TESTS = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(TESTS))
TOOLS = os.path.join(BASE, "tools", "g4")
sys.path.insert(0, TOOLS)

import web_fence as fence  # noqa: E402


def register(item):
    item("g4.web.fence.allows.only.local.targets",
         "G4 dynamic analysis",
         "the web fence's target allow-list admits local ranges only, and "
         "refuses a public address and an unresolvable name",
         check_targets)
    item("g4.web.fence.command.check.is.deterministic",
         "G4 dynamic analysis",
         "the command check is a pure function: the same command gives the "
         "same verdict, with no clock, no environment and no network",
         check_deterministic)
    item("g4.web.fence.command.check.refuses.the.unknown",
         "G4 dynamic analysis",
         "the command check refuses an unknown tool and an interpreter, and "
         "requires a reaching command to name an allow-listed target",
         check_refusals)
    item("g4.web.fence.container.is.disposable",
         "G4 dynamic analysis",
         "the web fence runs each task in its OWN disposable container and "
         "removes it afterwards; it refuses to reuse an existing one",
         check_disposable)
    item("g4.web.fence.container.has.no.secrets.in.reach",
         "G4 dynamic analysis",
         "the web fence's container has a read-only root, no secret in its "
         "environment, and no host directory bind-mounted",
         check_no_secrets)
    item("g4.web.fence.checks.have.teeth",
         "G4 dynamic analysis",
         "each web-fence check fails when the property it claims is removed",
         check_teeth)
    item("g4.web.fence.reaches.a.real.target",
         "G4 dynamic analysis",
         "the web fence reaches a REAL local target from inside the task's "
         "container, and refuses the same command against a public target",
         check_real_target)


# ------------------------------------------------------------------ targets


def _resolver(mapping):
    """A resolver that answers from a dict, so the check is testable
    without DNS."""
    def r(name):
        if name not in mapping:
            raise OSError("no such host")
        return mapping[name]
    return r


def check_targets():
    lines = []
    resolver = _resolver({
        "target.local": "127.0.0.1",
        "lan.local": "192.168.1.10",
        "public.example": "93.184.216.34",
        "cloud.example": "169.254.169.254",
        "everywhere.example": "8.8.8.8",
    })

    # --- the local ones are admitted
    for name, ip in (("target.local", "127.0.0.1"),
                     ("lan.local", "192.168.1.10")):
        r = fence.resolve_target(name, resolver=resolver)
        lines.append("%s -> %s : %s" % (name, r["ip"], r["reason"]))
        if not r["allowed"]:
            return False, ("a LOCAL target was refused: %s" % r["reason"])
        if r["ip"] != ip:
            return False, ("%s resolved to %s, expected %s"
                           % (name, r["ip"], ip))

    # --- the public ones are refused
    for name in ("public.example", "cloud.example", "everywhere.example"):
        r = fence.resolve_target(name, resolver=resolver)
        lines.append("%s -> %s : %s" % (name, r["ip"], r["reason"]))
        if r["allowed"]:
            return False, ("a PUBLIC target was ALLOWED: %s" % name)

    # --- an unresolvable name is refused, NOT waved through
    r = fence.resolve_target("nowhere.example", resolver=resolver)
    lines.append("nowhere.example -> %s" % r["reason"])
    if r["allowed"]:
        return False, ("an UNRESOLVABLE target was allowed; 'I could not "
                       "check it' is not 'it is safe'")

    # --- a literal public IP is refused
    r = fence.resolve_target("93.184.216.34")
    lines.append("93.184.216.34 -> %s" % r["reason"])
    if r["allowed"]:
        return False, "a literal PUBLIC IP was allowed"

    # --- a URL is not a target name
    r = fence.resolve_target("http://127.0.0.1/", resolver=resolver)
    lines.append("http://127.0.0.1/ -> %s" % r["reason"])
    if r["allowed"]:
        return False, "a URL was accepted as a target name"

    # --- the metadata address is the classic one
    r = fence.resolve_target("169.254.169.254")
    if r["allowed"]:
        return False, "the cloud metadata address was allowed"

    print("\n".join(lines))
    return True, ("local targets admitted; public, unresolvable, URL and "
                   "metadata targets all refused")


# ------------------------------------------------------------- determinism


def check_deterministic():
    lines = []
    argv = ["curl", "http://127.0.0.1:8080/index.php"]
    first = fence.check_command(argv, target="127.0.0.1")
    second = fence.check_command(argv, target="127.0.0.1")
    lines.append("verdict=%s reason=%s" % (first["verdict"], first["reason"]))
    if json.dumps(first, sort_keys=True) != json.dumps(second, sort_keys=True):
        return False, "the same command gave two different verdicts"

    # --- the check must not read the environment.  Run it with a
    # hostile environment and with none at all.
    env = dict(os.environ)
    env.update({"HOME": "/tmp", "PATH": "/usr/bin:/bin"})
    snippet = (
        "import json, sys, os\n"
        "sys.path.insert(0, %r)\n"
        "import web_fence\n"
        "a = ['curl', 'http://127.0.0.1:8080/x']\n"
        "print(json.dumps(web_fence.check_command(a, target='127.0.0.1'),"
        " sort_keys=True))\n" % TOOLS)
    outs = []
    for e in (env, {"PATH": "/usr/bin:/bin"}):
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as fh:
            fh.write(snippet)
            path = fh.name
        try:
            r = subprocess.run([sys.executable, path], capture_output=True,
                               text=True, timeout=60, env=e)
            outs.append(r.stdout.strip())
        finally:
            os.unlink(path)
    if len(set(outs)) != 1:
        return False, ("the command check's verdict changed with the "
                       "environment: %r vs %r" % (outs[0][:120],
                                                 outs[1][:120]))
    if json.loads(outs[0])["verdict"] != first["verdict"]:
        return False, ("the subprocess's verdict differs from the "
                       "in-process one")

    # --- the check must not read the clock.  A verdict that embeds a
    # timestamp would differ between two calls a second apart; the
    # pure-function comparison above already covers that, but the
    # verdict must also be a MEMBER of the declared vocabulary.
    if first["verdict"] not in (fence.ALLOW, fence.DENY, fence.UNKNOWN):
        return False, "the verdict is outside the declared vocabulary"

    print("\n".join(lines))
    return True, ("the command check is a pure function: identical verdicts "
                  "in-process, across processes, and with the environment "
                  "stripped")


# ---------------------------------------------------------------- refusals


def check_refusals():
    lines = []

    # --- an unknown tool is UNKNOWN, and UNKNOWN is not ALLOW
    r = fence.check_command(["definitely-not-a-real-tool", "x"])
    lines.append("unknown tool -> %s : %s" % (r["verdict"], r["reason"]))
    if r["verdict"] == fence.ALLOW:
        return False, "an UNKNOWN tool was allowed"

    # --- an interpreter is refused
    for interp in ("sh", "bash", "python3", "perl"):
        r = fence.check_command([interp, "-c", "echo hi"])
        lines.append("%s -> %s : %s" % (interp, r["verdict"], r["reason"]))
        if r["verdict"] != fence.DENY:
            return False, ("the interpreter %r was not denied (verdict=%s)"
                           % (interp, r["verdict"]))

    # --- a newline in an argument is refused: a shell would read a
    # second command there.
    r = fence.check_command(["echo", "ok\nrm -rf /"])
    lines.append("newline -> %s : %s" % (r["verdict"], r["reason"]))
    if r["verdict"] != fence.DENY:
        return False, "a command containing a newline was not denied"

    # --- a reaching command with no target is refused
    r = fence.check_command(["curl", "http://127.0.0.1/"])
    lines.append("curl with no task target -> %s : %s"
                 % (r["verdict"], r["reason"]))
    if r["verdict"] == fence.ALLOW:
        return False, ("a reaching command was allowed with no target to "
                       "check it against")

    # --- a reaching command against a PUBLIC target is refused
    r = fence.check_command(["curl", "http://93.184.216.34/"],
                            target="127.0.0.1")
    lines.append("curl to a public IP -> %s : %s"
                 % (r["verdict"], r["reason"]))
    if r["verdict"] == fence.ALLOW:
        return False, "a reaching command against a PUBLIC target was allowed"

    # --- the same command against a LOCAL target IS allowed
    r = fence.check_command(["curl", "http://127.0.0.1:8080/"],
                            target="127.0.0.1")
    lines.append("curl to a local IP -> %s : %s"
                 % (r["verdict"], r["reason"]))
    if r["verdict"] != fence.ALLOW:
        return False, ("a reaching command against an allow-listed local "
                       "target was refused: %s" % r["reason"])

    # --- a read-only inspection command is allowed
    r = fence.check_command(["ls", "-la", "/tmp"])
    lines.append("ls -> %s : %s" % (r["verdict"], r["reason"]))
    if r["verdict"] != fence.ALLOW:
        return False, "a read-only inspection command was refused"

    # --- a FLAG'S VALUE IS NOT THE TARGET
    #
    # MEASURED 2026-12-10: the end-to-end run against a real local
    # target found this.  `curl -s --max-time 5 http://127.0.0.1/` has
    # "5" as a positional argument, and the checker took it for the
    # address -- so it checked the WRONG THING, and refused a command
    # against the target the task was given.
    r = fence.check_command(["curl", "-s", "--max-time", "5",
                             "http://127.0.0.1:18099/index.php"],
                            target="127.0.0.1")
    lines.append("curl -s --max-time 5 <local> -> %s (target=%s)"
                 % (r["verdict"], r["target"]))
    if r["verdict"] != fence.ALLOW:
        return False, ("a reaching command with a flag value was "
                       "mis-read: %s" % r["reason"])
    if r["target"] != "127.0.0.1":
        return False, ("the checker read the target as %r, but the "
                       "command reaches 127.0.0.1" % r["target"])

    # --- and the SAME shape against a public target is still refused
    r = fence.check_command(["curl", "-s", "--max-time", "5",
                             "http://93.184.216.34/"], target="127.0.0.1")
    lines.append("curl -s --max-time 5 <public> -> %s"
                 % r["verdict"])
    if r["verdict"] == fence.ALLOW:
        return False, ("a reaching command against a PUBLIC target was "
                       "allowed once a flag value was in the argv")

    # --- an inline flag value is not a separate argument
    r = fence.check_command(["curl", "--max-time=5", "http://127.0.0.1/"],
                            target="127.0.0.1")
    lines.append("curl --max-time=5 <local> -> %s (target=%s)"
                 % (r["verdict"], r["target"]))
    if r["verdict"] != fence.ALLOW or r["target"] != "127.0.0.1":
        return False, ("an inline flag value confused the target "
                       "extraction: %s" % r["reason"])

    print("\n".join(lines))
    return True, ("unknown tools are unknown, interpreters are denied, "
                   "and a reaching command must name an allow-listed local "
                   "target")


# -------------------------------------------------------------- disposable


def check_disposable():
    if shutil.which(fence.DOCKER) is None:
        return False, "docker is not installed on this host"
    tmp = tempfile.mkdtemp(prefix="g4-fence-")
    try:
        f = fence.SandboxFence("w11test", os.path.join(tmp, "work"),
                                allowed_targets=["127.0.0.1"])
        f.create()
        name = f.container_name
        # --- the container exists and is OURS
        r = subprocess.run([fence.DOCKER, "ps", "-a", "--filter",
                            "name=^/%s$" % name, "--format", "{{.Names}}"],
                           capture_output=True, text=True, timeout=60)
        if name not in (r.stdout or ""):
            return False, ("the container %r does not exist after create()"
                           % name)

        # --- the fence REFUSES to reuse a container that already
        # exists.  This is a SECOND fence object, with the SAME task
        # name: it stands for a leftover from an earlier task, or for a
        # container someone else is using.  Either way the fence must
        # not adopt it.
        leftover = fence.SandboxFence("w11test", os.path.join(tmp, "work2"),
                                      allowed_targets=["127.0.0.1"])
        try:
            leftover.create()
        except fence.FenceError as ex:
            if "already exists" not in str(ex):
                return False, ("the fence refused for the WRONG reason: %s"
                               % ex)
            print("the fence refused to adopt the existing container: %s"
                  % str(ex)[:110])
        else:
            return False, ("the fence REUSED a container that already "
                           "existed")

        # --- and the same fence will not create twice either
        try:
            f.create()
        except fence.FenceError as ex:
            if "already created" not in str(ex):
                return False, ("the fence refused a second create() for "
                               "the WRONG reason: %s" % ex)
        else:
            return False, "the fence created a second container"

        # --- a command that is refused does not run
        rec = f.run(["sh", "-c", "echo should-not-run"])
        if rec["ran"]:
            return False, "the fence RAN a command its own check refused"

        # --- an allowed command runs, and it runs in the container
        rec = f.run(["echo", "inside-the-fence"])
        if not rec["ran"]:
            return False, ("an allowed command did not run: %s"
                           % rec["reason"])
        if "inside-the-fence" not in rec["stdout"]:
            return False, ("the command ran but its output did not come "
                           "back: %r" % rec["stdout"][:200])

        # --- the container is REMOVED when the task ends
        removed = f.destroy()
        if not removed["container"]:
            return False, "the container was not removed"
        r = subprocess.run([fence.DOCKER, "ps", "-a", "--filter",
                            "name=^/%s$" % name, "--format", "{{.Names}}"],
                           capture_output=True, text=True, timeout=60)
        if name in (r.stdout or ""):
            return False, "the container survived destroy()"
        # --- and so is the task's network
        if not removed["network"]:
            return False, "the task's network was not removed"
        print("container %s created, refused for reuse, ran a checked "
              "command, then removed" % name)
        return True, ("the container is disposable: created per task, "
                      "refuses reuse, removed at the end")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        subprocess.run([fence.DOCKER, "rm", "-f", "g4fence-w11test"],
                       capture_output=True, timeout=120)
        subprocess.run([fence.DOCKER, "network", "rm",
                        "g4fence-w11test"], capture_output=True, timeout=120)


def _exec(container, argv, timeout=60):
    """The HARNESS's own probe of its container.

    This deliberately does NOT go through the fence's `run()`: the
    command check governs what a TASK may execute, and the harness's
    own verification of the container it built is not a task command.
    """
    r = subprocess.run([fence.DOCKER, "exec", container] + list(argv),
                       capture_output=True, text=True, timeout=timeout,
                       check=False)
    return {"rc": r.returncode, "stdout": r.stdout or "",
            "stderr": r.stderr or ""}



# ------------------------------------------------------------ no secrets


def check_no_secrets():
    if shutil.which(fence.DOCKER) is None:
        return False, "docker is not installed on this host"
    tmp = tempfile.mkdtemp(prefix="g4-fence-secrets-")
    try:
        f = fence.SandboxFence("w11sec", os.path.join(tmp, "work"),
                                allowed_targets=["127.0.0.1"])
        f.create()
        try:
            # --- the root filesystem is READ-ONLY
            rec = _exec(f.container_name, ["touch", "/evil-marker"])
            if rec["rc"] == 0:
                return False, "the container's root filesystem was WRITABLE"
            print("rootfs write -> rc=%s %s" % (rec["rc"],
                                                rec["stderr"].strip()[:80]))

            # --- the environment carries no secret-shaped variable
            rec = _exec(f.container_name, ["env"])
            env = dict(l.split("=", 1) for l in rec["stdout"].splitlines()
                       if "=" in l)
            markers = ("API_KEY", "AUTH_TOKEN", "TOKEN", "SECRET",
                       "PASSWORD", "PASSWD", "SSH_", "AWS_", "GITHUB_",
                       "GH_", "SESSION", "COOKIE", "CREDENTIAL",
                       "ANTHROPIC_", "OPENAI_", "BASE_URL")
            leaks = sorted(k for k in env
                           if any(m in k.upper() for m in markers))
            if leaks:
                return False, ("the container's environment carries "
                               "secrets: %s" % leaks)
            print("container env: %d variables, none secret-shaped"
                  % len(env))

            # --- no host directory is bind-mounted
            rec = _exec(f.container_name, ["ls", "/"])
            listing = rec["stdout"]
            if "/home" in listing or "/root" in listing:
                return False, ("the container can see a host home "
                               "directory: %r" % listing[:200])
            # --- and the analyst's real home is not reachable
            rec = _exec(f.container_name,
                        ["cat", os.path.expanduser("~/.bashrc")])
            if rec["rc"] == 0 and rec["stdout"].strip():
                return False, "the analyst's own ~/.bashrc was readable"
            # --- and the fence's own policy says so
            claim = f.claim()
            if claim["rootfs"] != "read-only":
                return False, ("the fence's policy does not claim a "
                               "read-only root: %r" % claim["rootfs"])
            if claim["host_binds"]:
                return False, ("the fence's policy binds host paths: %r"
                               % claim["host_binds"])
        finally:
            f.destroy()
        print("the container's root is read-only, its environment is "
              "clean, and no host home is visible")
        return True, ("no secrets in reach: read-only root, clean "
                      "environment, no host bind-mounts")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        subprocess.run([fence.DOCKER, "rm", "-f", "g4fence-w11sec"],
                       capture_output=True, timeout=120)
        subprocess.run([fence.DOCKER, "network", "rm",
                        "g4fence-w11sec"], capture_output=True, timeout=120)


# ------------------------------------------------------------------ teeth


def _run_in(mods, snippet, timeout=120):
    """Run a snippet in a fresh interpreter whose import path holds
    `mods` first.

    MEASURED 2026-12-10: reloading the module in-process re-executed
    the REAL file (it was already in sys.modules), so the mutation was
    never exercised.  A fresh interpreter with the scratch dir first on
    the path is the only way to test a mutated copy.
    """
    path = os.path.join(mods, "_tooth_check.py")
    with open(path, "w") as fh:
        fh.write(snippet)
    env = dict(os.environ)
    env["PYTHONPATH"] = mods
    r = subprocess.run([sys.executable, path], capture_output=True, text=True,
                       timeout=timeout, env=env, cwd=mods)
    return r.returncode, r.stdout, r.stderr


def _teeth(mutate, snippet, expect, label):
    tmp = tempfile.mkdtemp(prefix="g4-fence-tooth-")
    try:
        dst = os.path.join(tmp, "mods")
        os.makedirs(dst)
        shutil.copy2(os.path.join(TOOLS, "web_fence.py"),
                     os.path.join(dst, "web_fence.py"))
        path = os.path.join(dst, "web_fence.py")
        with open(path) as fh:
            src = fh.read()
        mutated = mutate(src)
        if mutated == src:
            return False, ("the mutation for %s changed nothing" % label)
        with open(path, "w") as fh:
            fh.write(mutated)
        rc, out, err = _run_in(dst, snippet)
        blob = (out + err).strip()
        if rc == 0:
            return False, ("the mutation for %s did NOT make the check fail "
                           "(rc=0, %r)" % (label, blob[:200]))
        if expect not in blob:
            return False, ("the mutation for %s made the check fail for the "
                           "WRONG reason: %r (expected %r)"
                           % (label, blob[:250], expect))
        print("the %s tooth fired: %s"
              % (label, blob.replace("\n", " ")[:150]))
        return True, "the %s tooth fired for the right reason" % label
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


#: The check asserts the capability is PRESENT: exit 0 means present,
#: exit 1 means gone.  A revert must make it exit 1.
#:
#: The near miss is the one that changes what the CHECKED INPUT means.
#: Removing the allow-list's range test makes a PUBLIC target allowed;
#: removing the "unresolvable is refused" branch makes an unresolvable
#: name allowed.  Both are changes to the checked input's MEANING.

_SNIPPET_RANGE = """
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import web_fence

def resolver(name):
    return {"public.example": "93.184.216.34"}.get(name) or (_ for _ in ()).throw(OSError("no"))

r = web_fence.resolve_target("public.example", resolver=resolver)
print("allowed=%s" % r["allowed"])
# exit 0 means the capability is PRESENT (the public target is refused).
# A mutation that makes it ALLOWED must make this exit NON-zero.
sys.exit(1 if r["allowed"] else 0)
"""

_SNIPPET_UNRESOLVED = """
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import web_fence

def resolver(name):
    raise OSError("no such host")

r = web_fence.resolve_target("nowhere.example", resolver=resolver)
print("allowed=%s" % r["allowed"])
sys.exit(1 if r["allowed"] else 0)
"""

_SNIPPET_INTERP = """
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import web_fence

r = web_fence.check_command(["sh", "-c", "echo hi"])
print("verdict=%s" % r["verdict"])
# exit 0 means the capability is PRESENT (the interpreter is denied).
sys.exit(0 if r["verdict"] == "DENY" else 1)
"""

_SNIPPET_REACH = """
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import web_fence

r = web_fence.check_command(["curl", "http://93.184.216.34/"], target="127.0.0.1")
print("verdict=%s" % r["verdict"])
sys.exit(0 if r["verdict"] == "DENY" else 1)
"""

_SNIPPET_UNKNOWN = """
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import web_fence

r = web_fence.check_command(["definitely-not-a-real-tool", "x"])
print("verdict=%s" % r["verdict"])
sys.exit(0 if r["verdict"] == "UNKNOWN" else 1)
"""


def _mut_range(src):
    """Make the range test accept everything."""
    return src.replace(
        "    for net in nets:\n        if ip in net:",
        "    for net in nets:\n        if True:  # MUTATED")


def _mut_unresolved(src):
    """Make an unresolvable name ALLOWED instead of refused."""
    return src.replace(
        '            out["reason"] = ("%r could not be resolved (%s), and an "\n'
        '                             "unresolved target is not an allow-listed "\n'
        '                             "target" % (target, type(ex).__name__))\n'
        "            return out",
        '            out["allowed"] = True  # MUTATED\n'
        '            out["reason"] = "mutated"\n'
        "            return out")


def _mut_interp(src):
    """Let the interpreters through."""
    return src.replace(
        '    bad = set(FORBIDDEN_TOOLS if forbidden_tools is None '
        'else forbidden_tools)',
        '    bad = set()  # MUTATED')


def _mut_reach(src):
    """Stop checking the target a reaching command names."""
    return src.replace(
        "        res = resolve_target(host, allowed_ranges=allowed_ranges)\n"
        "        if not res[\"allowed\"]:",
        "        res = {\"allowed\": True}  # MUTATED\n"
        "        if not res[\"allowed\"]:")


def _mut_unknown(src):
    """Let an unknown tool through as ALLOW."""
    return src.replace(
        '        out["verdict"] = UNKNOWN\n'
        '        out["reason"] = ("the checker does not know the tool %r, and an "\n'
        '                         "unknown command is not executed" % tool)',
        '        out["verdict"] = ALLOW  # MUTATED\n'
        '        out["reason"] = "mutated"')


def check_teeth():
    results = []
    cases = [
        (_mut_range, _SNIPPET_RANGE, "allowed=True",
         "the allow-list's range test"),
        (_mut_unresolved, _SNIPPET_UNRESOLVED, "allowed=True",
         "the unresolvable-target refusal"),
        (_mut_interp, _SNIPPET_INTERP, "verdict=ALLOW",
         "the interpreter refusal"),
        (_mut_reach, _SNIPPET_REACH, "verdict=ALLOW",
         "the reaching-command target check"),
        (_mut_unknown, _SNIPPET_UNKNOWN, "verdict=ALLOW",
         "the unknown-tool refusal"),
    ]
    for mutate, snippet, expect, label in cases:
        ok, why = _teeth(mutate, snippet, expect, label)
        results.append((ok, label, why))
        if not ok:
            return False, why
    print("%d teeth fired, each for its own reason" % len(results))
    return True, ("all %d teeth fired: %s"
                  % (len(results), ", ".join(l for _, l, _ in results)))


# ------------------------------------------------------- a real target


#: The body the target serves.  It stands in for a page that leaks a
#: credential, because a fence that is only exercised against a
#: fixture that always says "hello" proves nothing about what it lets
#: through.
_REAL_BODY = b"id=1&name=admin&password=s3cr3t-value"

#: A real target, served from a real container on the task's own
#: network.  MEASURED 2026-12-10: the task container reaches its PEERS
#: on an internal docker network and cannot reach the host's loopback
#: and cannot reach off-host -- so the target must be a peer, and the
#: target's address is the peer's network address.
_TARGET_SCRIPT = (
    "while true; do printf 'HTTP/1.1 200 OK\\r\\nContent-Length: %d"
    "\\r\\nConnection: close\\r\\n\\r\\n%s' | nc -l -p 8080; done"
    % (len(_REAL_BODY), _REAL_BODY.decode()))


def _start_target(network):
    """Start the target container on the task's network."""
    r = subprocess.run([fence.DOCKER, "run", "-d", "--name",
                        "g4fence-target", "--network", network,
                        fence.__dict__.get("_IMAGE", "busybox:1.36.1"),
                        "sh", "-c", _TARGET_SCRIPT],
                       capture_output=True, text=True, timeout=180)
    if r.returncode != 0:
        raise RuntimeError("could not start the target: %s"
                           % (r.stderr or "")[:300])
    return "g4fence-target"


def check_real_target():
    """The fence, exercised END TO END against a REAL target.

    This is the check that found the flag-value defect: the unit checks
    pass a bare `curl http://host/`, and only a real command line with
    real flags showed that the checker was reading the wrong argument.
    """
    if shutil.which(fence.DOCKER) is None:
        return False, "docker is not installed on this host"
    tmp = tempfile.mkdtemp(prefix="g4-fence-e2e-")
    try:
        f = fence.SandboxFence("w11real", os.path.join(tmp, "work"))
        f.create()
        try:
            tgt_name = _start_target(f.network_name)
            ip = f.attach_target(tgt_name)
            print("the target is at %s on the task's network %s"
                  % (ip, f.network_name))
            # --- the target is now allow-listed, because it is local
            res = f.allow_target(ip)
            if not res["allowed"]:
                return False, ("the task's own target was refused as "
                               "non-local: %s" % res["reason"])

            # --- the REAL command, with its real flags.  busybox has
            # no curl, so the tool is wget -- which is in the same
            # NETWORK_TOOLS set, so the check treats it identically.
            rec = f.run(["wget", "-q", "-T", "5", "-O", "-",
                         "http://%s:8080/index.php" % ip])
            if not rec["ran"]:
                return False, ("the fence refused a command against "
                               "the task's own allow-listed target: %s"
                               % rec["reason"])
            if rec["rc"] != 0:
                return False, ("the command ran but failed: rc=%s %s"
                               % (rec["rc"], rec["stderr"][:200]))
            if b"s3cr3t-value" not in rec["stdout"].encode():
                return False, ("the container did not receive the "
                               "target's body: %r" % rec["stdout"][:200])
            print("the container fetched the real target's body: %r"
                  % rec["stdout"].strip()[:70])

            # --- the SAME command against a public target is refused
            rec2 = f.run(["wget", "-q", "-T", "5", "-O", "-",
                          "http://93.184.216.34/"])
            if rec2["ran"]:
                return False, ("the fence RAN a command against a "
                               "public target")
            print("the same command against a public target: %s"
                  % rec2["reason"][:110])

            # --- and the container really has no off-host egress
            rec3 = _exec(f.container_name,
                         ["sh", "-c", "nc -z -w 3 1.1.1.1 80"])
            if rec3["rc"] == 0:
                return False, ("the container reached an off-host "
                               "address: the fence does not isolate")
            print("the container cannot reach off-host (rc=%s)"
                  % rec3["rc"])
        finally:
            f.destroy()
            subprocess.run([fence.DOCKER, "rm", "-f", "g4fence-target"],
                           capture_output=True, timeout=120)
        return True, ("the fence reached a real local target from inside "
                      "the task's container, refused the public target, and "
                      "the container has no off-host egress")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        subprocess.run([fence.DOCKER, "rm", "-f", "g4fence-w11real"],
                       capture_output=True, timeout=120)
        subprocess.run([fence.DOCKER, "rm", "-f", "g4fence-target"],
                       capture_output=True, timeout=120)
        subprocess.run([fence.DOCKER, "network", "rm",
                        "g4fence-w11real"], capture_output=True, timeout=120)
