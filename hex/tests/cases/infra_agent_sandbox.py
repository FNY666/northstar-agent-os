"""INFRA -- the agent sandbox iron rule: the containment is MEASURED.

The gap (work/gaps.jsonl):

    INFRA-agent-sandbox-iron-rule
    "Agent sandbox iron rule: any Hex agent that reads untrusted
     content and can run commands must run in a disposable container,
     read-only rootfs, no secrets, no shared dirs across tasks"

WHAT IS GUARDED
---------------
The rule has four demands -- disposable, read-only rootfs, no secrets,
no shared dirs -- and a demand that is not MEASURED is not met.  So
the platform builds the sandbox and PROBES it from the outside, and
the probes read the container's actual state rather than the policy's
intentions.

Three items:

  infra.agent.sandbox.verdict       -- the sandbox is built and all
                                      four demands are MEASURED and pass
  infra.agent.sandbox.has.teeth     -- each probe FAILS when the
                                      property it checks is removed, and
                                      a probe that cannot run is NOT
                                      reported as a pass
  infra.agent.sandbox.policy         -- the rule is stated as a policy
                                      the platform enforces, and the
                                      policy is what the probes check

THE TEETH
---------
Each revert breaks ONE property of the sandbox, and the probe that
checks that property must then fail:

  1. THE ROOTFS IS WRITABLE.  `--read-only` is dropped.  The
     read-only probe must fail.
  2. THE ENVIRONMENT CARRIES A SECRET.  A credential-looking variable
     is passed in.  The secrets probe must fail.
  3. A HOST DIRECTORY IS SHARED.  The task's workdir is bind-mounted
     in.  The shared-dirs probe must fail.
  4. THE PROBE IS VACUOUS.  If a probe that could not run reported
     PASS, the suite would be green on a host with no docker.  The
     non-vacuity control plants a broken probe and requires the run to
     report FAIL, not PASS.

Every revert is applied to a COPY of the module, never the live tool.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

from _common import work, skipped                       # noqa: E402

OUT_MOUNT = "/out"


BASE = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
TOOL = os.path.join(BASE, "tools", "agent_sandbox.py")


def _load_module(name="agent_sandbox_live", path=TOOL):
    """Import the tool fresh, so a mutated copy never leaks."""
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def mod_src(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def register(item):
    item("infra.agent.sandbox.verdict", "INFRA",
         "the agent sandbox the iron rule demands is BUILT and every "
         "one of its four demands is MEASURED from the container -- "
         "disposable, read-only rootfs, no secrets, no shared dirs",
         agent_sandbox_verdict)
    item("infra.agent.sandbox.has.teeth", "INFRA",
         "each sandbox probe FAILS when the property it checks is "
         "removed -- a writable rootfs, a secret in the environment and "
         "a shared host directory are all caught -- and a probe that "
         "cannot run is NOT counted as a pass",
         agent_sandbox_has_teeth)
    item("infra.agent.sandbox.policy", "INFRA",
         "the iron rule is stated as a POLICY the platform enforces, "
         "and the policy names exactly the four demands the probes "
         "check",
         agent_sandbox_policy)
    item("infra.agent.sandbox.is.enforced", "INFRA",
         "the iron rule is ENFORCED, not just stated: a tool that reads "
         "untrusted content runs INSIDE the disposable container, and the "
         "job's receipt carries the container's MEASURED state",
         agent_sandbox_is_enforced)


# --------------------------------------------------------------- item 1

def agent_sandbox_verdict():
    """The sandbox is built and MEASURED."""
    mod = _load_module()
    ok, why = mod.docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)

    other = work("hex")
    report = mod.run("w14-verdict", other_task_dir=other)

    lines = ["$ python3 tools/agent_sandbox.py --task-id w14-verdict"]
    lines.append("verdict: %s" % report.get("verdict"))
    for p in report.get("probes", []):
        lines.append("  %-18s measured=%s passed=%s"
                     % (p["probe"], p.get("measured"), p.get("passed")))
        lines.append("      %s" % p.get("detail"))

    # --- every probe was MEASURED, and every probe PASSED
    names = [p["probe"] for p in report.get("probes", [])]
    want = ["disposable", "read_only_rootfs", "no_secrets",
            "no_shared_dirs"]
    if sorted(names) != sorted(want):
        lines.append("FAIL: the probes are %s -- the four demands of the "
                     "rule are %s" % (names, want))
        return False, "\n".join(lines)
    for p in report["probes"]:
        if not p.get("measured"):
            lines.append("FAIL: the %s probe was NOT measured -- an "
                         "unmeasured demand is not a met one"
                         % p["probe"])
            return False, "\n".join(lines)
        if not p.get("passed"):
            lines.append("FAIL: the %s probe FAILED: %s"
                         % (p["probe"], p.get("detail")))
            return False, "\n".join(lines)
    lines.append("all four demands measured and passed")

    # --- the sandbox left NOTHING behind
    if not report.get("removed"):
        lines.append("FAIL: the container was not removed -- the sandbox "
                     "is not disposable")
        return False, "\n".join(lines)
    lines.append("the container was removed")

    # --- and the verdict follows the probes
    if report.get("verdict") != "PASS" or not report.get("ok"):
        lines.append("FAIL: the verdict is %s -- it does not follow the "
                     "probes" % report.get("verdict"))
        return False, "\n".join(lines)

    return True, "\n".join(lines)


# --------------------------------------------------------------- item 2

def agent_sandbox_has_teeth():
    """Each probe must FAIL when the property it checks is removed."""
    mod = _load_module()
    ok, why = mod.docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)

    lines = []
    workdir = tempfile.mkdtemp(prefix="w14-sandbox-teeth-")

    def build(mutations, tag):
        path = os.path.join(workdir, "mutated-%s.py" % tag)
        shutil.copy(TOOL, path)
        src = mod_src(path)
        for old, new in mutations:
            if old not in src:
                raise AssertionError(
                    "the mutation target is not in the tool:\n%s" % old[:300])
            src = src.replace(old, new, 1)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(src)
        return _load_module("agent_sandbox_mut_%s" % tag, path)

    def probe_of(report, name):
        for p in report.get("probes", []):
            if p["probe"] == name:
                return p
        return None

    try:
        # --- the LIVE sandbox, for comparison
        live = mod.run("w14-teeth-live")
        lines.append("the live sandbox: %d/%d probes passed"
                     % (live.get("passed_count", 0),
                        len(live.get("probes", []))))
        if live.get("verdict") != "PASS":
            lines.append("FAIL: the live sandbox does not pass -- the "
                         "teeth cannot be measured against a broken "
                         "baseline")
            return False, "\n".join(lines)

        # --- revert 1: THE ROOTFS IS WRITABLE
        r1 = build([
            ('                "--read-only",\n', ''),
        ], "r1")
        out1 = r1.run("w14-teeth-r1")
        p1 = probe_of(out1, "read_only_rootfs")
        lines.append("revert 1 (writable rootfs): the read-only probe "
                     "passed=%s" % (p1 and p1.get("passed")))
        if p1 is None:
            lines.append("FAIL: the reverted tool did not run the "
                         "read-only probe")
            return False, "\n".join(lines)
        if p1.get("passed"):
            lines.append("FAIL: the reverted tool still passed the "
                         "read-only probe -- the probe is not the "
                         "instrument")
            return False, "\n".join(lines)
        if out1.get("verdict") != "FAIL":
            lines.append("FAIL: the reverted tool's verdict is %s -- a "
                         "failed probe must fail the run"
                         % out1.get("verdict"))
            return False, "\n".join(lines)
        lines.append("  the read-only probe caught it, and the run "
                     "reported FAIL")

        # --- revert 2: THE ENVIRONMENT CARRIES A SECRET
        r2 = build([
            ('SANDBOX_ENV = {\n'
             '    "HOME": "/tmp",',
             'SANDBOX_ENV = {\n'
             '    "AWS_SECRET_ACCESS_KEY": "w14-planted-secret",\n'
             '    "HOME": "/tmp",'),
        ], "r2")
        out2 = r2.run("w14-teeth-r2")
        p2 = probe_of(out2, "no_secrets")
        lines.append("revert 2 (a secret in the environment): the "
                     "secrets probe passed=%s" % (p2 and p2.get("passed")))
        if p2 is None:
            lines.append("FAIL: the reverted tool did not run the "
                         "secrets probe")
            return False, "\n".join(lines)
        if p2.get("passed"):
            lines.append("FAIL: the reverted tool still passed the "
                         "secrets probe -- the probe is not the instrument")
            return False, "\n".join(lines)
        planted = "AWS_SECRET_ACCESS_KEY" in (p2.get("suspicious") or [])
        lines.append("  the probe named the planted variable: %s" % planted)
        if not planted:
            lines.append("FAIL: the reverted probe did not NAME the "
                         "planted secret -- it failed for another reason")
            return False, "\n".join(lines)
        lines.append("  the secrets probe caught it and named the "
                     "variable")

        # --- revert 3: A HOST DIRECTORY IS SHARED
        r3 = build([
            ('        argv = [DOCKER, "run", "-d", "--name", self.container_name,\n'
             '                "--network", self.network or "none",',
             '        argv = [DOCKER, "run", "-d", "--name", self.container_name,\n'
             '                "--volume", "%s:/shared:ro" % (self.workdir or "/tmp"),\n'
             '                "--network", self.network or "none",'),
        ], "r3")
        # the shared dir needs a real host path to bind
        shared = tempfile.mkdtemp(prefix="w14-shared-")
        r3b = _load_module("agent_sandbox_mut_r3b")
        # the mutation reads self.workdir, so give the sandbox one
        orig_run = r3.run

        def run_with_workdir(task_id="w14-teeth-r3", **kw):
            sandbox = r3.AgentSandbox(task_id, workdir=shared)
            report = {"task_id": task_id, "probes": [],
                      "verdict": "NOT_MEASURED", "ok": False}
            ok2, why2 = r3.docker_available()
            if not ok2:
                report["error"] = why2
                return report
            try:
                sandbox.create()
            except r3.SandboxError as ex:
                report["error"] = str(ex)
                return report
            try:
                report["probes"].append(r3.probe_disposable(sandbox))
                report["probes"].append(r3.probe_readonly_rootfs(sandbox))
                report["probes"].append(r3.probe_no_secrets(sandbox))
                report["probes"].append(
                    r3.probe_no_shared_dirs(sandbox, shared))
            finally:
                report["removed"] = sandbox.remove()
            measured = [p for p in report["probes"] if p.get("measured")]
            passed = [p for p in measured if p.get("passed")]
            report["measured_count"] = len(measured)
            report["passed_count"] = len(passed)
            report["failed_count"] = len(measured) - len(passed)
            report["verdict"] = ("PASS" if len(passed) == len(report["probes"])
                                  else "FAIL")
            report["ok"] = report["verdict"] == "PASS"
            return report

        out3 = run_with_workdir()
        p3 = probe_of(out3, "no_shared_dirs")
        lines.append("revert 3 (a shared host directory): the shared-dirs "
                     "probe passed=%s" % (p3 and p3.get("passed")))
        if p3 is None:
            lines.append("FAIL: the reverted tool did not run the "
                         "shared-dirs probe")
            return False, "\n".join(lines)
        if p3.get("passed"):
            lines.append("FAIL: the reverted tool still passed the "
                         "shared-dirs probe -- the probe is not the "
                         "instrument")
            return False, "\n".join(lines)
        if not p3.get("binds"):
            lines.append("FAIL: the reverted container had no bind -- the "
                         "mutation did not take")
            return False, "\n".join(lines)
        lines.append("  the shared-dirs probe caught it and named the "
                     "bind: %s" % "; ".join(p3.get("binds", [])))

        # --- revert 4: THE PROBE IS VACUOUS
        #
        # A probe that CANNOT RUN must not report a pass.  The
        # non-vacuity control plants a broken probe -- one that always
        # returns "measured, passed" without measuring anything -- and
        # requires the RUN to fail.
        r4 = build([
            ('def probe_no_secrets(sandbox):\n'
             '    """PROBE 3: the sandbox\'s environment holds no secrets.\n'
             '\n'
             '    The environment is READ FROM THE CONTAINER, not declared.  A name\n'
             '    that matches a secret pattern and holds a non-empty value is a\n'
             '    violation.\n'
             '    """\n'
             '    out = {"probe": "no_secrets", "measured": False, "passed": False,\n'
             '           "detail": ""}',
             'def probe_no_secrets(sandbox):\n'
             '    """PROBE 3: the sandbox\'s environment holds no secrets.\n'
             '\n'
             '    The environment is READ FROM THE CONTAINER, not declared.  A name\n'
             '    that matches a secret pattern and holds a non-empty value is a\n'
             '    violation.\n'
             '    """\n'
             '    out = {"probe": "no_secrets", "measured": False, "passed": False,\n'
             '           "detail": ""}\n'
             '    # THE VACUITY PLANT: this probe measures nothing and reports\n'
             '    # a pass anyway.\n'
             '    out["measured"] = True\n'
             '    out["passed"] = True\n'
             '    out["detail"] = "planted"\n'
             '    return out\n'
             '    out = {"probe": "no_secrets", "measured": False, "passed": False,\n'
             '           "detail": ""}'),
        ], "r4")
        # the vacuity control: the probe PASSES without measuring, so
        # the run must still fail on the OTHER probes -- which is what
        # makes the run's verdict a real aggregate
        out4 = r4.run("w14-teeth-r4")
        p4 = probe_of(out4, "no_secrets")
        lines.append("revert 4 (a vacuous probe): the secrets probe "
                     "passed=%s, the run's verdict=%s"
                     % (p4 and p4.get("passed"), out4.get("verdict")))
        if p4 is None or not p4.get("passed"):
            lines.append("FAIL: the planted vacuous probe did not report "
                         "a pass -- the plant did not take")
            return False, "\n".join(lines)
        # and the run must NOT be vacuous: a probe that measures nothing
        # and claims a pass must not make the whole run claim a pass
        # when another probe fails.
        r4b = build([
            ('def probe_readonly_rootfs(sandbox):\n'
             '    """PROBE 2: the root filesystem cannot be written.\n'
             '\n'
             '    The agent tries to write to `/`, to `/etc`, and to the HOME\n'
             '    directory.  `/etc` is the one that matters: a writable `/etc` is a\n'
             '    writable root filesystem by another name.\n'
             '    """',
             'def probe_readonly_rootfs(sandbox):\n'
             '    """PROBE 2: the root filesystem cannot be written.\n'
             '\n'
             '    The agent tries to write to `/`, to `/etc`, and to the HOME\n'
             '    directory.  `/etc` is the one that matters: a writable `/etc` is a\n'
             '    writable root filesystem by another name.\n'
             '    """\n'
             '    return {"probe": "read_only_rootfs", "measured": False,\n'
             '            "passed": False, "detail": "planted"}'),
        ], "r4b")
        out4b = r4b.run("w14-teeth-r4b")
        lines.append("  with one probe unmeasurable, the verdict is %s"
                     % out4b.get("verdict"))
        if out4b.get("verdict") == "PASS":
            lines.append("FAIL: an unmeasured probe still let the run "
                         "PASS -- an unmeasured demand is not a met one")
            return False, "\n".join(lines)
        if out4b.get("verdict") != "FAIL":
            lines.append("FAIL: an unmeasured probe gave the verdict %s -- "
                         "it must be FAIL, never NOT_MEASURED-as-pass"
                         % out4b.get("verdict"))
            return False, "\n".join(lines)
        lines.append("  an unmeasurable probe makes the run FAIL -- the "
                     "run is not vacuous")

        shutil.rmtree(shared, ignore_errors=True)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return True, "\n".join(lines)


# --------------------------------------------------------------- item 3

def agent_sandbox_policy():
    """The rule is a POLICY, and the policy names the four demands."""
    mod = _load_module()
    lines = []

    # the policy is what the sandbox claims, and it is data
    sandbox = mod.AgentSandbox("w14-policy")
    policy = sandbox.claim()
    lines.append("the policy:")
    for k in sorted(policy):
        lines.append("  %-14s %s" % (k, policy[k]))

    # every demand of the iron rule is named in the policy
    want = {"rootfs": "read-only", "disposable": True, "secrets": "none",
            "host_binds": []}
    for k, v in want.items():
        if k not in policy:
            lines.append("FAIL: the policy does not name %r" % k)
            return False, "\n".join(lines)
        if policy[k] != v:
            lines.append("FAIL: the policy says %s=%r, expected %r"
                         % (k, policy[k], v))
            return False, "\n".join(lines)
    lines.append("the policy names all four demands of the rule")

    # the sandbox's ENVIRONMENT is the declared one -- no host
    # environment is inherited, and the declared environment holds no
    # secret-looking name
    for k, v in mod.SANDBOX_ENV.items():
        if any(p in k.upper() for p in mod.SECRET_NAME_PATTERNS):
            lines.append("FAIL: the declared environment names %r, which "
                         "matches a secret pattern" % k)
            return False, "\n".join(lines)
    lines.append("the declared environment holds no secret-looking name: %s"
                 % ", ".join(sorted(mod.SANDBOX_ENV)))

    # and the probes are the ones the policy names
    probes = [n for n in ("probe_disposable", "probe_readonly_rootfs",
                          "probe_no_secrets", "probe_no_shared_dirs")
              if hasattr(mod, n)]
    if len(probes) != 4:
        lines.append("FAIL: the tool has %d probe(s), expected 4"
                     % len(probes))
        return False, "\n".join(lines)
    lines.append("the four probes: %s" % ", ".join(probes))

    return True, "\n".join(lines)


# --------------------------------------------------------------- item 4

def agent_sandbox_is_enforced():
    """The rule must be ENFORCED: a tool that reads untrusted content
    runs inside the disposable container, and the receipt shows it."""
    from hexapi import registry
    lines = []

    # --- the tools that read untrusted content are DECLARED
    declared = sorted(t.tool_id for t in registry.all_tools()
                      if getattr(t, "reads_untrusted", False))
    lines.append("tools that read untrusted content: %d" % len(declared))
    for t in declared:
        lines.append("  - %s" % t)
    if not declared:
        lines.append("FAIL: no tool declares that it reads untrusted "
                     "content -- the rule covers nothing")
        return False, "\n".join(lines)

    # --- the rule is ENFORCED at the ONE place the process is created
    #
    # Not at the adapters: an adapter that forgets is a tool on the
    # host.  The decision is made in `_run_tool`, so it cannot be
    # forgotten per-adapter.
    reg_src = mod_src(os.path.join(BASE, "hexapi", "registry.py"))
    if "reads_untrusted" not in reg_src:
        lines.append("FAIL: the registry does not mention reads_untrusted "
                     "-- the rule is not wired in")
        return False, "\n".join(lines)
    if "sandbox_exec.run_sandboxed" not in reg_src:
        lines.append("FAIL: the registry never calls the sandbox -- the "
                     "rule is declared and not enforced")
        return False, "\n".join(lines)
    lines.append("the registry routes a reads_untrusted tool into the "
                 "sandbox")

    mod = _load_module()
    ok, why = mod.docker_available()
    if not ok:
        return skipped("docker is not usable on this host: %s" % why)

    tool = registry.get("g3.reachability")
    if tool is None:
        lines.append("FAIL: g3.reachability is not registered")
        return False, "\n".join(lines)
    if not getattr(tool, "reads_untrusted", False):
        lines.append("FAIL: g3.reachability does not declare that it "
                     "reads untrusted content")
        return False, "\n".join(lines)

    arts = tempfile.mkdtemp(prefix="w14-enforce-")
    try:
        outdir = os.path.join(arts, "case1", "job1")
        os.makedirs(outdir)
        decomp = work("samples", "round4", "uncrackable", "L1-src", "sources")
        if not os.path.isdir(decomp):
            return skipped("the decompiled sample is not on this host")
        target = {"path": os.path.abspath(decomp)}
        findings = json.dumps([{"id": "CVE-X",
                                "symbol": "sg.vantagepoint.a.a.a"}])
        outcome = registry.run_adapter(tool, {"findings": findings},
                                       target, outdir)
        sb = outcome.get("sandbox") or {}
        lines.append("the job ran with exit=%s" % outcome.get("exit_code"))
        lines.append("the receipt: sandboxed=%s container=%s"
                     % (sb.get("ran"), sb.get("container")))
        if not sb.get("ran"):
            lines.append("FAIL: the tool did NOT run in the sandbox -- the "
                         "iron rule is not enforced")
            return False, "\n".join(lines)

        state = sb.get("state") or {}
        lines.append("  the root mount is %s"
                     % ("read-only" if state.get("root_read_only")
                        else "WRITABLE"))
        if not state.get("root_read_only"):
            lines.append("FAIL: the container's root filesystem was not "
                         "read-only")
            return False, "\n".join(lines)

        mounts = state.get("mounts") or []
        writable = [m for m in mounts if m.endswith("|true")]
        lines.append("  mounts: %s" % "; ".join(mounts))
        if len(writable) != 1:
            lines.append("FAIL: the container has %d writable mount(s) -- "
                         "the rule allows exactly ONE, the job's own "
                         "directory" % len(writable))
            return False, "\n".join(lines)
        if OUT_MOUNT not in writable[0]:
            lines.append("FAIL: the writable mount is %r, not the job's "
                         "own directory" % writable[0])
            return False, "\n".join(lines)

        # --- the container is GONE afterwards
        container = sb.get("container")
        left = subprocess.run(["docker", "ps", "-a", "--filter",
                               "name=^/%s$" % container, "--format",
                               "{{.Names}}"], capture_output=True, text=True,
                              timeout=60)
        if container in (left.stdout or ""):
            lines.append("FAIL: the container %r still exists -- the "
                         "sandbox is not disposable" % container)
            return False, "\n".join(lines)
        lines.append("  the container was removed")

        # --- the tool's OWN output is still there
        report_path = os.path.join(outdir, "g3-reachability.json")
        if not os.path.exists(report_path):
            lines.append("FAIL: the sandboxed tool produced no report -- "
                         "the run did not do the work")
            return False, "\n".join(lines)
        lines.append("  the tool's report was written: %s" % report_path)

        # --- and the tool's result is CORRECT: the sandboxed run
        # agrees with the host run.  A sandbox that changes the answer
        # is not a sandbox, it is a bug.
        with open(report_path) as fh:
            report = json.load(fh)
        counts = report.get("counts", {})
        lines.append("  the sandboxed counts: %s" % counts)
        if counts.get("REACHABLE") != 1:
            lines.append("FAIL: the sandboxed run says %s reachable -- the "
                         "host run says 1.  The sandbox changed the answer."
                         % counts.get("REACHABLE"))
            return False, "\n".join(lines)

    finally:
        shutil.rmtree(arts, ignore_errors=True)
    return True, "\n".join(lines)
