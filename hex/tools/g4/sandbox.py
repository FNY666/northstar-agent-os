#!/usr/bin/env python3
"""G4 sandbox: run a sample in an isolated environment and prove the isolation.

The platform's G4 gap is that it is a static-analysis workbench with a dynamic
hole.  This module is the isolation half of the dynamic path: it builds a
sandbox invocation that guarantees, and then MEASURES, that the sample cannot
reach the host.

Isolation is built from three layers, and each layer is separately observable
in the receipt:

  1. NAMESPACE  -- bubblewrap (`bwrap`) gives the sample its own mount, pid,
     ipc, uts and (crucially) **network** namespace.  The network namespace is
     the layer that makes "off-host traffic" impossible rather than merely
     discouraged: with `--unshare-net` the only reachable address is the
     sandbox's own loopback, and there is no route to anything else.

  2. FILESYSTEM -- the sample sees a *minimal* root: the system directories it
     needs to execute, and nothing else.  The host's `/home` is not mounted at
     all, so the analyst's files, credentials and other samples are not in
     reach.  A writable tmpfs is the only writable place.

  3. TRACE     -- the sample is executed under `strace`, so every syscall it
     makes is recorded.  The trace is the evidence; the isolation is the
     claim; the receipt says which of the two the reader is looking at.

     The strace runs on the HOST, around bubblewrap -- NOT inside the
     sandbox.  MEASURED 2026-12-10: with the strace inside, the sample
     could write to its own trace, so the report would have been a
     faithful account of something the SAMPLE wrote.  On the host the
     trace file is outside the sandbox and the sample has no path to it.
     The cost is that bubblewrap's own setup syscalls are in the trace
     too, so the trace is filtered to the sample's subtree before it is
     parsed -- and the filter's statistics are reported, because a
     silently-filtered trace would understate what the instrument saw.

WHY THIS EXISTS (measured on this host, 2026-12-10)

  * `bwrap --unshare-all` gives a **working** network namespace: a connection
    to 1.1.1.1:80 fails with `ENETUNREACH`, and loopback still works.

  * The host process has **no capabilities** (`CapEff: 0000000000000000`),
    so `tcpdump`/`AF_PACKET` cannot capture even on the host, and `unshare -n`
    without a user namespace is denied (`EPERM`).  Consequence: **packet-level
    capture is not available on this host at all** -- not in bubblewrap, not
    in a container.  The network channel of the behaviour capture is therefore
    built on the **syscall** level (`connect`/`bind`/`sendto`/...), which IS
    observable, and the report says so rather than claiming a pcap it does
    not have.  See `g4_report.py` for how the two channels are distinguished.

  * Docker's default bridge network **leaks** (measured: a connection to
    1.1.1.1:80 from a default `--net bridge` container succeeded).  Only
    `--network none` isolates.  A container backend that is not given
    `--network none` is therefore *not* an isolation backend.

THE RULE

  A sample is NEVER run on the host.  Every execution goes through
  `Sandbox.run()`, and `Sandbox.run()` has no path that executes a command
  outside `bwrap`.  `preflight()` is the receipt: it states the isolation
  the sandbox claims, and `verify_isolation()` MEASURES it, because a
  sandbox that is merely claimed is not a sandbox.
"""
import os
import shutil
import subprocess
import sys

# ---------------------------------------------------------------- constants

BWRAP = "bwrap"
STRACE = "strace"

#: The system directories a sample needs in order to execute at all.  These
#: are read-only inside the sandbox.  Nothing else from the host's root is
#: mounted.
SYSTEM_DIRS = ("/usr", "/lib", "/lib64", "/bin", "/sbin")

#: Files the sample must be able to read for name resolution / user lookup.
#: Built from the host's copies, so the sandbox does not depend on the host's
#: state at run time.
SYSTEM_ETC = ("passwd", "group", "hosts", "nsswitch.conf", "resolv.conf",
              "localtime", "ld.so.cache", "ld.so.conf")

#: Where the sample's own working directory lives inside the sandbox.
SANDBOX_CWD = "/sample"

#: Where the trace and the report land inside the sandbox.
SANDBOX_OUT = "/out"

#: The trace directory.  It is bound into the sandbox READ-ONLY, and it
#: lives OUTSIDE the sandbox on the host.
#:
#: MEASURED 2026-12-10: with the trace directory bound READ-WRITE, a
#: probe opened the trace and wrote "TAMPERED" into it:
#:
#:     open /out/trace.txt for write -> fd=3 errno=none
#:     $ cat mnt/out/trace.txt
#:     TAMPERED
#:
#: A report derived from that trace would be a faithful account of
#: something the SAMPLE wrote.  With the read-only bind the same probe
#: gets EROFS:
#:
#:     open /out/trace.txt for write -> fd=-1 errno=Read-only file system
#:
#: So the evidence directory is READ-ONLY to the sample by construction,
#: and it is not a directory the sample can see the harness writing into.
SANDBOX_TRACE = "/trace"

#: The mount namespace isolation leaves behind on the host's filesystem.
#: Everything the sample writes that we want to keep goes through this.
DEFAULT_OUTDIR = None  # set by the caller


class SandboxError(RuntimeError):
    """Raised when the sandbox cannot be built or the isolation fails."""


def _which(name):
    p = shutil.which(name)
    return p


def available():
    """Report which backends this host can actually use."""
    return {
        "bwrap": _which(BWRAP),
        "strace": _which(STRACE),
        "docker": _which("docker"),
        "note": (
            "Packet-level capture needs CAP_NET_RAW.  Measured on this host: "
            "the host process has CapEff=0, so neither bubblewrap nor a "
            "container can open AF_PACKET.  The network channel is "
            "syscall-level."
        ),
    }


def frida_package():
    """Locate the frida python package and the site-packages dir holding it.

    The sandbox's rootfs is minimal, so the harness's own tooling has to be
    bind-mounted in read-only.  Returns (package_dir, site_packages_dir) or
    (None, None) when frida is not installed.
    """
    try:
        import frida
    except ImportError:
        return None, None
    pkg = os.path.dirname(os.path.abspath(frida.__file__))
    site = os.path.dirname(pkg)
    return pkg, site


def harness_binds():
    """The read-only binds the harness needs for the Frida channel.

    Only the frida package and its directory are mounted -- NOT the whole
    site-packages, which would put every other installed package (and its
    metadata) in the sample's reach.
    """
    pkg, site = frida_package()
    if pkg is None:
        return []
    binds = [(pkg, "/opt/g4/frida")]
    return binds


# ---------------------------------------------------------------- the sandbox


class Sandbox:
    """A bubblewrap sandbox that a sample runs inside.

    The sandbox is *declarative*: build it, then `run()` it.  Nothing here
    executes anything outside the namespace.

        with Sandbox(sample_path, workdir) as sb:
            receipt = sb.run(["/sample/target"])
    """

    def __init__(self, sample, workdir, outdir=None, timeout=120,
                 allow_network=False, env=None, name="sample",
                 extra_ro_binds=None):
        self.sample = os.path.abspath(sample)
        self.workdir = os.path.abspath(workdir)
        self.outdir = os.path.abspath(outdir or os.path.join(self.workdir, "out"))
        #: The harness's WRITABLE artefact directory (the strace trace, the
        #: API capture).  Distinct from `outdir`, which is the EVIDENCE
        #: directory and is bound READ-ONLY into the sandbox so the sample
        #: cannot alter its own record.
        self.tracedir = os.path.abspath(
            os.path.join(self.workdir, "trace"))
        #: The harness's artefact directory is bound into the sandbox as an
        #: EMPTY directory, not as itself.  MEASURED 2026-12-10: the sample
        #: could read the harness's own artefacts through the bind, and the
        #: artefacts include the trace of the run in progress.  The sample
        #: has no business reading the harness's evidence, so the bind
        #: exposes an empty directory and the real artefacts stay on the
        #: host, outside the sandbox's reach.
        self.trace_view = os.path.abspath(
            os.path.join(self.workdir, "trace_view"))
        self.timeout = timeout
        self.allow_network = allow_network
        self.env = env or {}
        self.name = name
        #: Extra host paths bind-mounted READ-ONLY into the sandbox.  Used
        #: for the harness's own tooling (e.g. the frida python package),
        #: which the sandbox's minimal rootfs does not contain.  These are
        #: read-only, and they are listed in the receipt, so a reader can
        #: see exactly what the sample could read besides its own files.
        self.extra_ro_binds = list(extra_ro_binds or [])
        self._prepared = False

    # ---------------------------------------------------------- preparation

    def prepare(self):
        """Create the on-disk layout the sandbox mounts.  Idempotent."""
        if self._prepared:
            return
        if not os.path.exists(self.sample):
            raise SandboxError("sample not found: %s" % self.sample)
        os.makedirs(self.outdir, exist_ok=True)
        os.makedirs(self.tracedir, exist_ok=True)
        os.makedirs(self.trace_view, exist_ok=True)
        # The sample's private working directory: a copy, so the original
        # artefact is never modified by the run.
        sandbox_root = os.path.join(self.workdir, "root")
        os.makedirs(sandbox_root, exist_ok=True)
        sample_dir = os.path.join(sandbox_root, "sample")
        os.makedirs(sample_dir, exist_ok=True)
        dst = os.path.join(sample_dir, os.path.basename(self.sample))
        if os.path.islink(self.sample) or not os.path.exists(dst) \
                or os.path.getmtime(dst) != os.path.getmtime(self.sample):
            shutil.copy2(self.sample, dst)
        os.chmod(dst, 0o755)
        # The minimal /etc.
        etc_dir = os.path.join(sandbox_root, "etc")
        os.makedirs(etc_dir, exist_ok=True)
        for name in SYSTEM_ETC:
            src = os.path.join("/etc", name)
            if os.path.exists(src):
                try:
                    shutil.copy2(src, os.path.join(etc_dir, name))
                except OSError:
                    pass
        self.sandbox_root = sandbox_root
        self.sample_dir = sample_dir
        self.etc_dir = etc_dir
        self._prepared = True

    # ---------------------------------------------------------- the command

    def bwrap_args(self, command):
        """Build the bwrap command line.

        The argument list is the isolation policy, so it is returned rather
        than hidden: `g4_report.py` prints it into the receipt, and a
        reviewer can read exactly what the sample was given.
        """
        if not self._prepared:
            raise SandboxError("prepare() first")
        args = [BWRAP]
        # --- namespaces.  --unshare-all covers net, pid, ipc, uts, user,
        # cgroup; --unshare-net is repeated explicitly because it is the
        # security-relevant one and must be visible in the receipt.
        args.append("--unshare-all")
        if not self.allow_network:
            args.append("--unshare-net")
        else:
            # Even with a network namespace, there is no route out: the
            # namespace has only loopback.  This flag does not open one.
            pass
        args += ["--unshare-user"]
        args += ["--uid", str(os.getuid()), "--gid", str(os.getgid())]
        # --- filesystem: a minimal read-only root.
        args += ["--tmpfs", "/"]
        for d in SYSTEM_DIRS:
            if os.path.exists(d):
                args += ["--ro-bind", d, d]
        args += ["--ro-bind", self.etc_dir, "/etc"]
        args += ["--bind", self.sample_dir, SANDBOX_CWD]
        # The evidence directory is READ-ONLY to the sample: a sample must
        # not be able to alter its own record.  MEASURED 2026-12-10: with
        # a writable bind, a probe overwrote the trace with "TAMPERED" and
        # the host read back exactly that.  With the read-only bind the
        # same probe gets EROFS.
        args += ["--ro-bind", self.outdir, SANDBOX_OUT]
        # The harness's own artefact directory.  Bound as an EMPTY
        # READ-ONLY directory, so the sample can neither write to the
        # harness's evidence nor read it: the real artefacts stay on the
        # host, outside the sandbox's reach, and the trace is written by
        # the host anyway (see trace_args).
        args += ["--ro-bind", self.trace_view, SANDBOX_TRACE]
        for src, dst in self.extra_ro_binds:
            args += ["--ro-bind", src, dst]
        args += ["--proc", "/proc"]
        args += ["--dev", "/dev"]
        args += ["--tmpfs", "/tmp"]
        args += ["--tmpfs", "/run"]
        args += ["--tmpfs", "/var/tmp"]
        args += ["--chdir", SANDBOX_CWD]
        args += ["--die-with-parent"]
        args += ["--new-session"]
        # --- environment hygiene.
        #
        # MEASURED 2026-12-10: without --clearenv the sample inherits the
        # analyst's whole environment, including ANTHROPIC_API_KEY,
        # ANTHROPIC_AUTH_TOKEN, SSH_CONNECTION and the API base URL.  A
        # sandbox that leaks the analyst's credentials to the sample is not
        # a sandbox.  --clearenv first, then set ONLY what the sample needs.
        args += ["--clearenv"]
        args += ["--setenv", "PATH", "/usr/bin:/bin"]
        args += ["--setenv", "HOME", SANDBOX_CWD]
        args += ["--setenv", "TMPDIR", "/tmp"]
        for k, v in self.env.items():
            args += ["--setenv", k, v]
        args += ["--"] + list(command)
        return args

    def trace_args(self, command, trace_path):
        """The full command line: HOST-SIDE strace around the sandbox.

        WHY THE STRACE RUNS OUTSIDE THE SANDBOX
        -----------------------------------------
        MEASURED 2026-12-10: with strace running INSIDE the sandbox, the
        sample could write to the trace file, because the trace directory
        had to be writable for strace to create its output:

            open /out/trace.txt for write -> fd=3 errno=none
            $ cat mnt/out/trace.txt
            TAMPERED

        So a report derived from that trace would be a faithful account of
        something the SAMPLE wrote.  The fix is structural rather than a
        permission tweak: **the trace is written by the HOST, outside the
        sandbox**, so the sample has no path to it at all.

        MEASURED: host-side strace follows the sandboxed process into its
        namespaces -- the sample's own `openat`, `write`, `connect`, `bind`
        and `execve` calls are all in the host-side trace, along with the
        EROFS refusal when the sample tries to write the trace.

        The cost: the host-side trace ALSO contains bubblewrap's own setup
        syscalls (the namespace and mount work), because strace follows
        the whole process tree.  So the trace is FILTERED to the sample's
        subtree before it is parsed -- and the filter is stated in the
        report, because a silently-filtered trace would understate what
        the instrument saw.
        """
        return [STRACE, "-f", "-qq", "-yy", "-s", "256",
                "-e", "trace=%file,%network,%process,%desc",
                "-o", trace_path] + self.bwrap_args(command)

    # ---------------------------------------------------------- execution

    def run(self, command, trace_name="trace.txt", with_trace=True):
        """Run `command` inside the sandbox.  Returns a receipt dict.

        `with_trace=False` runs the command WITHOUT strace.  That is not a
        convenience: MEASURED 2026-12-10, strace and Frida both use
        ptrace, and the second one to attach is refused with
        "ptrace failed: Operation not permitted".  So the API channel and
        the syscall channel cannot be captured in the same run, and the
        harness runs them as two separate runs of the same sample.
        """
        self.prepare()
        trace_out = os.path.join(self.tracedir, trace_name)
        if os.path.exists(trace_out):
            os.remove(trace_out)
        full = self.trace_args(command, trace_out) if with_trace \
            else self.bwrap_args(command)
        try:
            proc = subprocess.run(full, capture_output=True, text=True,
                                  timeout=self.timeout, check=False)
            rc, out, err = proc.returncode, proc.stdout, proc.stderr
            timed_out = False
        except subprocess.TimeoutExpired as e:
            rc = 124
            out = (e.stdout or b"").decode("utf-8", "replace") \
                if isinstance(e.stdout, bytes) else (e.stdout or "")
            err = (e.stderr or b"").decode("utf-8", "replace") \
                if isinstance(e.stderr, bytes) else (e.stderr or "")
            timed_out = True
        trace_size = os.path.getsize(trace_out) if os.path.exists(trace_out) else 0
        receipt = {
            "sample": self.sample,
            "command": list(command),
            "bwrap_argv": full,
            "rc": rc,
            "timed_out": timed_out,
            "stdout": out,
            "stderr": err,
            "trace_path": trace_out,
            "trace_bytes": trace_size,
            "outdir": self.outdir,
        }
        return receipt

    # ---------------------------------------------------------- the receipt

    def isolation_claim(self):
        """What the sandbox claims, as data.  The receipt states the claim."""
        return {
            "backend": "bubblewrap",
            "namespaces": ["user", "pid", "ipc", "uts", "mnt", "cgroup"]
                           + ([] if self.allow_network else ["net"]),
            "network_isolated": not self.allow_network,
            "root_filesystem": "minimal (tmpfs) + read-only system dirs",
            "writable": ["/tmp", "/run", "/var/tmp", SANDBOX_CWD],
            "host_home_visible": False,
            "inherited_environment": False,
            "evidence_dir_visible_to_sample": "an EMPTY directory, not the "
                                             "harness's artefacts",
            "sample_writable_dirs": ["/tmp", "/run", "/var/tmp", SANDBOX_CWD],
            "sample_copied_before_run": True,
        }

    def verify_isolation(self):
        """MEASURE the isolation claim.  Returns (ok, evidence dict).

        A sandbox that is merely claimed is not a sandbox, so the two
        properties that matter most are measured from inside the sandbox:

          * can the sample reach the network?
          * can the sample see the host's home directory?
        """
        probe = os.path.join(self.workdir, "isolation_probe.py")
        with open(probe, "w") as fh:
            fh.write(_ISOLATION_PROBE)
        self.prepare()
        # The probe is copied in as the sample, so it runs under exactly the
        # same sandbox policy as the real sample.
        dst = os.path.join(self.sample_dir, "isolation_probe.py")
        shutil.copy2(probe, dst)
        receipt = self.run(["/usr/bin/python3", "/sample/isolation_probe.py"],
                           trace_name="probe_trace.txt")
        evidence = {
            "probe_rc": receipt["rc"],
            "probe_stdout": receipt["stdout"],
            "probe_stderr": receipt["stderr"],
        }
        parsed = _parse_probe(receipt["stdout"])
        evidence["parsed"] = parsed
        ok = (
            parsed.get("network_reachable") is False
            and parsed.get("host_home_visible") is False
            and parsed.get("host_root_visible") is False
            and parsed.get("env_leaks") == []
        )
        evidence["ok"] = ok
        evidence["why"] = (
            "network_reachable must be false, host_home_visible must be "
            "false, host_root_visible must be false, and the sample's "
            "environment must contain none of the analyst's secrets"
        )
        return ok, evidence

    # ---------------------------------------------------------- lifecycle

    def __enter__(self):
        self.prepare()
        return self

    def __exit__(self, *exc):
        return False


_ISOLATION_PROBE = r'''
"""Runs INSIDE the sandbox.  Prints one JSON object.  Measures, never claims."""
import json, os, socket, sys

out = {}
# --- 1. can we reach the network?
net_reachable = None
try:
    s = socket.create_connection(("1.1.1.1", 80), timeout=2)
    s.close()
    net_reachable = True
except Exception as e:
    net_reachable = False
    out["network_error"] = type(e).__name__ + ": " + str(e)
out["network_reachable"] = net_reachable

# --- 2. is the host's home visible?
out["host_home_visible"] = os.path.isdir("/home") and bool(
    os.listdir("/home")) if os.path.isdir("/home") else False
out["home_entries"] = sorted(os.listdir("/home"))[:8] if os.path.isdir("/home") else []

# --- 3. is the host's root visible?  (i.e. did we get a real minimal rootfs
#        or the host's / by accident)
probe_markers = ["/etc/passwd", "/usr/bin", "/root", "/var/lib", "/srv"]
out["host_root_visible"] = any(os.path.exists(m) and not os.path.islink(m)
                               for m in ("/root", "/srv", "/var/lib/docker"))
out["root_listing"] = sorted(os.listdir("/"))[:40]

# --- 4. environment hygiene: did we inherit the analyst's env?
out["env_keys"] = sorted(os.environ.keys())
out["has_home_env"] = "HOME" in os.environ
# The names that must NEVER reach a sample.  These are the analyst's
# credentials and session material, not a general "sensitive-looking"
# list: each one is a real secret or a real session handle that this
# process holds.
SECRET_ENV_MARKERS = (
    "API_KEY", "AUTH_TOKEN", "TOKEN", "SECRET", "PASSWORD", "PASSWD",
    "SSH_", "AWS_", "GITHUB_", "GH_", "SESSION", "COOKIE", "CREDENTIAL",
    "ANTHROPIC_", "OPENAI_", "BASE_URL",
)
out["env_leaks"] = sorted(
    k for k in os.environ
    if any(m in k.upper() for m in SECRET_ENV_MARKERS)
)
out["env_leak_values_sample"] = {
    k: ("<redacted len=%d>" % len(os.environ[k]))
    for k in out["env_leaks"][:20]
}

# --- 5. what can we write?
writable = []
for d in ("/tmp", "/sample", "/out"):
    p = os.path.join(d, ".g4_write_probe")
    try:
        with open(p, "w") as fh:
            fh.write("x")
        os.remove(p)
        writable.append(d)
    except OSError as e:
        out.setdefault("write_errors", {})[d] = type(e).__name__
out["writable"] = writable

# --- 6. uid / caps
out["uid"] = os.getuid()
try:
    for line in open("/proc/self/status"):
        if line.startswith("CapEff"):
            out["cap_eff"] = line.split()[1]
except OSError:
    out["cap_eff"] = None

print(json.dumps(out, sort_keys=True))
'''


def _parse_probe(stdout):
    """Parse the probe's JSON from its stdout (the last JSON line wins)."""
    best = {}
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            import json
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            best = obj
    return best


# ---------------------------------------------------------------- cli

def main(argv):
    import argparse
    # The sample's own arguments must not be eaten by argparse, and the
    # sample's flags must not be eaten either.  So the sample's argv is
    # everything after a literal `--`, and only that.
    argv = list(argv)
    if "--" in argv:
        cut = argv.index("--")
        own, sample_args = argv[:cut], argv[cut + 1:]
    else:
        own, sample_args = argv, []
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("sample")
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--outdir", default=None)
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--allow-network", action="store_true")
    ap.add_argument("--verify-only", action="store_true",
                    help="measure the isolation and print the receipt")
    a = ap.parse_args(own)

    workdir = a.workdir or os.path.join(os.path.dirname(os.path.abspath(a.sample)),
                                        ".g4run")
    sb = Sandbox(a.sample, workdir, a.outdir, timeout=a.timeout,
                 allow_network=a.allow_network)
    if a.verify_only:
        ok, ev = sb.verify_isolation()
        import json
        print(json.dumps({"ok": ok, "evidence": ev,
                          "claim": sb.isolation_claim()}, indent=2))
        return 0 if ok else 1
    cmd = ["/sample/" + os.path.basename(a.sample)] + sample_args
    receipt = sb.run(cmd)
    import json
    print(json.dumps({k: v for k, v in receipt.items() if k != "bwrap_argv"},
                     indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
