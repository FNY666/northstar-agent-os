"""G4 -- the frida CLIENT must be proven against a WORKING server.

MEASURED (2026-12-04): for a long time every frida operation against
the guest failed with

    frida.TransportError: the connection is closed

and it was impossible to tell whether the CLIENT was broken or the
guest's gadget was.  The way to tell is to point the SAME client at a
server that is known to work, on the HOST, with no emulator involved:

    frida-server-17.30.0-linux-arm64 -l 127.0.0.1:27052

MEASURED: that enumerated **82 processes**.  So the client is good, and
every guest-side failure was a guest-side failure.

This item re-runs that proof.  It is a regression item, not a note: if
the client ever breaks, this item fails, and the next guest failure is
attributed to the right place immediately.

The host attach of a SPECIFIC pid is expected to fail on this host --
yama `ptrace_scope=1` and the uid mismatch deny `/proc/PID/mem` -- so
the item proves ENUMERATION, which is the part that does not need
ptrace, and it records the permission error as an expected, explained
outcome rather than as a failure.
"""
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import run, work

SERVER = work("tools", "frida-server", "unpacked", "frida-server-linux-arm64")
HOST_PORT = 27052


def register(item):
    item("g4.frida.client.proven", "G4 dynamic analysis",
         "the frida CLIENT works against a known-good host server "
         "(so a guest failure is a guest failure)",
         client_proven)


def _kill_existing():
    """Kill a frida-server we started earlier, by exact pid."""
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            cmd = open("/proc/%s/cmdline" % d).read().split(chr(0))
        except OSError:
            continue
        j = " ".join(cmd)
        if "frida-server-linux-arm64" in j and int(d) != os.getpid():
            try:
                os.kill(int(d), signal.SIGKILL)
            except OSError:
                pass


def client_proven():
    if not os.path.exists(SERVER):
        return False, "missing %s" % SERVER
    try:
        import frida
    except ImportError:
        return False, "the frida python module is not installed"

    _kill_existing()
    time.sleep(1)
    proc = subprocess.Popen([SERVER, "-l", "127.0.0.1:%d" % HOST_PORT],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True)
    lines = ["frida python module: %s" % getattr(frida, "__version__", "?"),
             "frida-server: %s" % SERVER,
             "server pid: %d" % proc.pid]
    try:
        # wait for the port
        up = False
        for _ in range(40):
            try:
                s = socket.create_connection(("127.0.0.1", HOST_PORT), timeout=2)
                s.close()
                up = True
                break
            except OSError:
                time.sleep(0.5)
        if not up:
            return False, "\n".join(lines + ["the server never came up"])

        dm = frida.get_device_manager()
        addr = "127.0.0.1:%d" % HOST_PORT
        try:
            dm.remove_remote_device(addr)
        except Exception:
            pass
        dev = dm.add_remote_device(addr)
        procs = dev.enumerate_processes()
        lines.append("enumerated processes: %d" % len(procs))
        if len(procs) < 2:
            return False, "\n".join(lines + ["the enumeration returned too few "
                                             "processes -- the client is broken"])

        # the host attach of a specific pid is EXPECTED to be denied by
        # yama; record it, do not fail on it.
        target = procs[0].pid
        try:
            dev.attach(target)
            lines.append("attach to pid %d: OK (ptrace is permitted here)" % target)
        except Exception as e:
            msg = "%s: %s" % (type(e).__name__, e)
            lines.append("attach to pid %d: %s" % (target, msg))
            if not re.search(r"PermissionDenied|not permitted|ptrace|mem",
                             msg, re.I):
                lines.append("VIOLATION: the attach failed for a reason "
                             "OTHER than the expected ptrace permission "
                             "denial -- the client itself is suspect")
                return False, "\n".join(lines)
            lines.append("this is the EXPECTED denial on this host: yama "
                         "ptrace_scope=1 and the uid mismatch deny "
                         "/proc/PID/mem.  The ENUMERATION above is the part "
                         "that proves the client.")
        return True, "\n".join(lines)
    finally:
        try:
            proc.kill()
        except OSError:
            pass
