#!/usr/bin/env python3
"""Hex -- DVWA as a PEER TARGET on a task's fence network.

WHY THIS EXISTS
---------------
The fence (tools/g4/web_fence.py) fences the TASK; the target is the
thing the task was told to attack.  A target that lives on the HOST's
loopback is unreachable from inside the fence's container, because an
INTERNAL docker network has no default route -- so the target has to
be a container on the task's own network, where its address falls
inside the allow-listed local space by construction.

This module is the plumbing for that: it starts DVWA as a peer, hands
back the address, and takes it away again.

THE DISPOSABLE RULE
-------------------
Everything this module creates is removed when the task ends: the
target container, the task container, and the task network.  A peer
target that outlives its task is exactly the leftover the fence's own
rule forbids.

OWN LAB ONLY
------------
The target's address is always inside the task's internal network.  No
external target is ever named, and the module refuses to start a
target that is not on that network.
"""
import hashlib
import os
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from web_fence import SandboxFence, FenceError  # noqa: E402

#: The image.  Its digest is RECORDED by `image_digest()` so the
#: evidence says which bits were scanned, not merely "DVWA".
DVWA_IMAGE = "vulnerables/web-dvwa:latest"
DVWA_PLATFORM = "linux/amd64"       # the image is amd64; the host is arm64

#: The image's own start script, inlined rather than run, so the
#: container's command line is visible in `docker inspect`.
START_SCRIPT = r"""
chown -R mysql:mysql /var/lib/mysql /var/run/mysqld 2>/dev/null
service mysql start
service apache2 start
echo READY
tail -f /var/log/apache2/*.log
"""

DOCKER = "docker"


class TargetError(RuntimeError):
    """The peer target could not be stood up."""


def image_digest(image=DVWA_IMAGE):
    """The image's repo digest, or None."""
    r = subprocess.run([DOCKER, "inspect", "-f",
                        "{{if .RepoDigests}}{{index .RepoDigests 0}}"
                        "{{else}}{{.Id}}{{end}}", image],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        return None
    return (r.stdout or "").strip() or None


def pull(image=DVWA_IMAGE):
    """Pull the image.  Returns (digest, output)."""
    r = subprocess.run([DOCKER, "pull", "--platform", DVWA_PLATFORM, image],
                       capture_output=True, text=True, timeout=1800)
    out = (r.stdout or "") + (r.stderr or "")
    if r.returncode != 0:
        raise TargetError("could not pull %s: %s" % (image, out[-400:]))
    return image_digest(image), out


def start_peer(network, name, image=DVWA_IMAGE):
    """Start DVWA as a peer container ON the task's network.

    Returns (container_name, address).  The container is started with
    `--network <network>` so it is a PEER of the task container, not a
    container on the default bridge: on the default bridge the target
    would be reachable from the host and the task's allow-list would
    have to be trusted for that.
    """
    r = subprocess.run([DOCKER, "run", "-d", "--name", name,
                        "--platform", DVWA_PLATFORM,
                        "--network", network,
                        "--entrypoint", "bash", image, "-c", START_SCRIPT],
                       capture_output=True, text=True, timeout=600)
    if r.returncode != 0:
        raise TargetError("could not start the peer target: %s"
                          % ((r.stderr or r.stdout or "").strip()[-400:]))

    # Wait for the peer to answer.
    #
    # MEASURED 2026-12-11: the DVWA image has NO curl and NO wget --
    # only php -- so the probe is a one-liner php file_get_contents(),
    # not a curl.  Probing with a tool the image does not have would
    # have hung here for the full 300 s and then failed for the wrong
    # reason.
    deadline = time.time() + 300
    last = ""
    while time.time() < deadline:
        try:
            r2 = subprocess.run(
                [DOCKER, "exec", name, "php", "-r",
                 "echo @file_get_contents('http://127.0.0.1/login.php') ? "
                 "'200' : 'NO';"],
                capture_output=True, text=True, timeout=90)
            last = (r2.stdout or "").strip()
        except subprocess.TimeoutExpired:
            last = "timeout"
        if last == "200":
            break
        time.sleep(3)
    else:
        raise TargetError("the peer target never answered on its own "
                          "loopback (last probe %r)" % last)

    r = subprocess.run([DOCKER, "inspect", "-f",
                        "{{range .NetworkSettings.Networks}}"
                        "{{.IPAddress}}{{end}}", name],
                       capture_output=True, text=True, timeout=60)
    ip = (r.stdout or "").strip()
    if not ip:
        raise TargetError("the peer target has no address on %r" % network)
    return name, ip


def remove_peer(name):
    """Remove the peer target container."""
    subprocess.run([DOCKER, "rm", "-f", name], capture_output=True,
                   text=True, timeout=180)


def ensure_image(image=DVWA_IMAGE):
    """Make sure the image is present; pull it if it is not."""
    r = subprocess.run([DOCKER, "image", "inspect", image],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        return pull(image)
    return image_digest(image), "already present"


class DvwaPeer(object):
    """A DVWA peer target on a task's fence network, and the fence
    itself, torn down together.

    Used as a context manager:

        with DvwaPeer("w11dvwa") as peer:
            url = peer.base_url      # http://<peer address>

    The teardown removes the peer container, the task container and the
    task network, in that order, so nothing is left behind.
    """

    def __init__(self, task_id, workdir=None, image=DVWA_IMAGE,
                 fence_image="busybox:1.36.1"):
        self.task_id = task_id
        self.image = image
        self.workdir = workdir or os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "..", "..", "work",
            "g4_runs", "dvwa-%s" % task_id)
        self.fence = SandboxFence(task_id, self.workdir,
                                  image=fence_image)
        self.peer_name = "g4dvwa-%s" % task_id
        self.peer_ip = None
        self.digest = None

    # -- lifecycle ------------------------------------------------------

    def start(self):
        """Start the fence and the peer.  Returns the peer's base URL."""
        self.digest, _pull_out = ensure_image(self.image)
        self.fence.create()
        self.peer_name, self.peer_ip = start_peer(
            self.fence.network_name, self.peer_name, image=self.image)
        # The peer is a LOCAL address (172.16/12), so it is admissible --
        # and the fence checks that itself rather than trusting it.
        res = self.fence.allow_target(self.peer_ip)
        if not res.get("allowed"):
            raise TargetError("the peer target %r is not admissible: %s"
                              % (self.peer_ip, res.get("reason")))
        return self.base_url

    @property
    def base_url(self):
        return "http://%s" % self.peer_ip

    def stop(self):
        """Remove the peer, the task container and the task network."""
        remove_peer(self.peer_name)
        return self.fence.destroy()

    def revive(self):
        """Bring a DEAD peer back, WITHOUT recreating anything.

        MEASURED 2026-12-11: under host load the peer's apache/mysql
        died while a scan was running.  The obvious repair -- tear the
        whole peer down and build it again -- costs a network removal
        and a fresh container start (~40 s under emulation), and on a
        loaded host the `docker rm` of the peer hung for 300 s.

        But the peer's CONTAINER is usually still there: it is the
        SERVICES inside it that died.  So the cheap repair is to start
        the services again in the SAME container, which keeps the
        address (the fence's allow-list still holds) and costs
        seconds.  If the container itself is gone, this returns False
        and the caller falls back to a full rebuild.
        """
        try:
            r = subprocess.run(
                [DOCKER, "exec", self.peer_name, "bash", "-c",
                 "service mysql start >/dev/null 2>&1; "
                 "service apache2 start >/dev/null 2>&1; "
                 "echo REVVED"],
                capture_output=True, text=True, timeout=180)
        except subprocess.TimeoutExpired:
            return False
        if "REVVED" not in (r.stdout or ""):
            return False
        # The container is alive again: re-probe it on its own loopback.
        deadline = time.time() + 120
        while time.time() < deadline:
            try:
                r2 = subprocess.run(
                    [DOCKER, "exec", self.peer_name, "php", "-r",
                     "echo @file_get_contents('http://127.0.0.1/login.php') ? "
                     "'200' : 'NO';"],
                    capture_output=True, text=True, timeout=60)
                if (r2.stdout or "").strip() == "200":
                    return True
            except subprocess.TimeoutExpired:
                pass
            time.sleep(3)
        return False

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()
        return False


def leftovers(prefix="g4"):
    """What this module may have left behind: the containers and the
    networks whose names begin with the prefix."""
    containers, networks = [], []
    r = subprocess.run([DOCKER, "ps", "-a", "--format", "{{.Names}}"],
                       capture_output=True, text=True, timeout=120)
    for line in (r.stdout or "").splitlines():
        if line.strip().startswith(prefix):
            containers.append(line.strip())
    r = subprocess.run([DOCKER, "network", "ls", "--format", "{{.Name}}"],
                       capture_output=True, text=True, timeout=120)
    for line in (r.stdout or "").splitlines():
        if line.strip().startswith(prefix):
            networks.append(line.strip())
    return {"containers": containers, "networks": networks}


# --------------------------------------------------------------- the shared peer

_SHARED = {"peer": None}
#: The shared peer's lifecycle is LOCKED.  MEASURED 2026-12-11: two
#: checks that each decided the peer was dead and each started a new
#: one raced each other's cleanup, and the run failed with "network
#: already exists" and "network not found" -- failures of the harness,
#: reported as failures of the checks.
_SHARED_LOCK = threading.RLock()


def shared_peer(task_id="w11dvwashared"):
    """The lab's peer target, started ONCE per process.

    Starting DVWA under emulation takes ~40 s (mysql + apache), and
    several case modules need it.  The peer is shared so it is started
    once; it is still disposed of at process exit, so nothing outlives
    the run.

    The SHARED peer is NOT the disposable one: `check_disposable` starts
    its own peer to prove the teardown, because a shared peer that
    outlives its task is exactly what the fence's rule forbids.

    MEASURED 2026-12-11: two case modules that shared ONE peer name
    and ran at the SAME time fought over it -- one module's teardown
    removed the other's target, and the victim failed with "the peer
    target never answered".  The peer name is therefore per-MODULE, so
    two modules cannot collide.  (They still share the docker daemon,
    so running two of them at once is slow -- but it is no longer
    wrong.)
    """
    with _SHARED_LOCK:
        if _SHARED.get("peer") is None:
            peer = DvwaPeer(task_id)
            _SHARED["peer"] = peer    # set BEFORE the start, so a
            #                        # start that fails leaves no
            #                        # half-state behind
            # A leftover from an EARLIER run of this task id is ours
            # to clear: the fence refuses to adopt an existing
            # container because it cannot tell a leftover from
            # somebody else's, but here the name is ours.
            clear_task(task_id)
            try:
                peer.start()
            except Exception:
                _SHARED["peer"] = None
                raise
        return _SHARED["peer"]


def clear_task(task_id, settle_s=5):
    """Remove EVERYTHING a task of this id may have left behind.

    MEASURED 2026-12-11: a run that is KILLED (a background task
    reaching its time limit) leaves its containers and its network
    behind, and the fence then REFUSES to start -- correctly, because
    it cannot tell a leftover from somebody else's.  A test that
    re-runs must therefore clear its OWN leftovers first; the refusal
    is the fence working, not a defect.

    MEASURED 2026-12-11: on a loaded host the docker daemon needs a
    moment to release a network after its containers are gone, and
    `docker network rm` then fails with "network has active endpoints".
    So the removal is RETRIED, and the wait between attempts is real
    time.
    """
    for name in ("g4dvwa-%s" % task_id, "g4fence-%s" % task_id):
        subprocess.run([DOCKER, "rm", "-f", name], capture_output=True,
                       text=True, timeout=300)
    net = "g4fence-%s" % task_id
    for _ in range(12):
        r = subprocess.run([DOCKER, "network", "rm", net],
                           capture_output=True, text=True, timeout=300)
        if r.returncode == 0:
            return True
        time.sleep(settle_s)
    return False


def revive_shared_peer():
    """Try to bring the shared peer back IN PLACE.

    Returns True if the peer answers again.  This is the CHEAP repair:
    the container and the network are untouched, so the fence's
    allow-list stays valid and no docker teardown races another
    check's setup.
    """
    with _SHARED_LOCK:
        peer = _SHARED.get("peer")
        if peer is None:
            return False
        try:
            if peer.revive():
                return True
        except Exception:                           # noqa
            return False
        # The container itself is gone: a full rebuild is the only way.
        reset_shared_peer()
        return False


def reset_shared_peer():
    """Drop the shared peer so the next call starts a fresh one."""
    with _SHARED_LOCK:
        peer = _SHARED.get("peer")
        if peer is not None:
            try:
                peer.stop()
            except Exception:                   # noqa
                pass
        _SHARED["peer"] = None


def _atexit():
    peer = _SHARED.get("peer")
    if peer is not None:
        try:
            peer.stop()
        except Exception:                       # noqa
            pass


try:
    import atexit
    atexit.register(_atexit)
except Exception:                               # noqa
    pass
