"""INFRA -- the dorm model host: the deployment is MEASURED from 140.

The gap (work/gaps.jsonl):

    INFRA-local-model-deploy-dorm-rtx3060ti
    "Deploy the model host on the dorm PC: get Windows-native Ollama
     0.40.19 serving (currently no 11434 listener) and reachable from
     140 over Tailscale (OLLAMA_HOST + firewall); acceptance is
     tools/local_model.py --health answering from 140"

WHAT IS MEASURED
----------------
The gap names an ACCEPTANCE CRITERION, and the criterion is an
observation made FROM 140 -- not a plan, not a deployment report, not
a screenshot.  So this item makes the observation:

  * the dorm's Ollama answers /api/version and reports 0.40.19 (the
    version the gap names);
  * /api/tags lists the models the host is supposed to serve;
  * the endpoint is REACHABLE OVER TAILSCALE, and the address is a
    Tailscale address in the tailnet -- not a LAN address, not
    127.0.0.1;
  * `tools/local_model.py --health` answers from 140 with no --url, so
    the DEFAULT endpoint is the dorm;
  * the endpoint answers a real /api/chat from 140 (a health check that
    only reads /api/tags proves the port is open, not that the model
    serves).

WHY THE DEFAULTS MATTER AND ARE MEASURED TOO
--------------------------------------------
MEASURED 2026-12-13: this host has NO local Ollama.  The supervisor
stopped it (`STOP-140-LOCAL-MODEL.md`) and moved inference to the dorm
GPU.  The client's default endpoint was still http://127.0.0.1:11434,
so `tools/local_model.py --health` with no --url failed with
"cannot reach http://127.0.0.1:11434" -- an honest report of a host
that does not serve there.  The deployment is not "done" for the
platform until the platform's own default points at the deployed host,
so the default is part of what this item measures.

THE TEETH
---------
A live item that cannot fail is not a measurement.  Two teeth:

  1. THE DEFAULT ENDPOINT.  A copy of the client whose DEFAULT_URL is
     the dead local address must fail the health check, while the
     unmutated client passes.  If the default were changed to any
     other address the mutation would be invisible, so the tooth also
     requires the default to be EXACTLY the dorm address that answered.
  2. THE REACHABILITY IS OVER TAILSCALE.  A copy of the check that
     reads the endpoint from a constant instead of from the tailscale
     peer list must be caught -- a 127.0.0.1 or LAN address would
     satisfy a naive reachability test and is NOT the deployment the
     gap describes.

Every mutation is applied to a COPY in a temp dir, never to the live
tool or the shared tree.
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import urllib.error
import urllib.request

#: The module must work BOTH under tests/run.py (where tests/cases is on
#: sys.path) and as a standalone script (which is how the second tooth
#: runs a MUTATED copy of it).  So the path is set up here rather than
#: relied upon.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _common import BASE, TOOLS, run, tool

TOOL = tool("local_model.py")

#: The dorm PC's Tailscale address.  It is written in the test as well
#: as in the client, so a change to the client's default that is NOT
#: this address is caught (the control below).
DORM_URL = "http://100.94.41.20:11434"
DORM_HOST = "100.94.41.20"

#: The Ollama version the gap names.
WANTED_VERSION = "0.40.19"

#: The models the deployment is supposed to serve.  The gap's
#: acceptance is the health check; the model list is what makes the
#: health check meaningful rather than an empty /api/tags.
WANTED_MODELS = ("llama31-abliterated:latest", "qwen2.5:0.5b")


def _get(url, path, timeout=20):
    with urllib.request.urlopen(url + path, timeout=timeout) as r:
        return json.loads(r.read().decode())


def _tailscale_peers():
    """The tailnet peers, as (hostname, ips).  Empty if tailscale is not
    usable -- the caller decides what an absent peer list means."""
    rc, out = run(["tailscale", "status", "--json"], timeout=30)
    if rc != 0:
        return None
    try:
        d = json.loads(out)
    except ValueError:
        return None
    peers = []
    for p in (d.get("Peer") or {}).values():
        peers.append((p.get("HostName") or "", p.get("TailscaleIPs") or []))
    return peers


def _tailscale_self():
    rc, out = run(["tailscale", "status", "--json"], timeout=30)
    if rc != 0:
        return None
    try:
        return json.loads(out).get("Self") or {}
    except ValueError:
        return None


def peer_for(address, peers):
    """Which tailnet peer holds this address?  (hostname, ips) or None.

    This is a PURE function on purpose: the reachability claim is
    "the dorm's address is a tailnet peer", and the question "which
    peer holds this address" is answerable without a network, so the
    claim can be checked against a list of peers that is KNOWN to be
    wrong.  That is what the second tooth does.
    """
    for host, ips in peers or []:
        if address in ips:
            return (host, ips)
    return None


# --------------------------------------------------------------- item 1

def dorm_endpoint_deployed():
    """The dorm's Ollama serves 0.40.19 and 140 reaches it."""
    lines = []

    # 1. the version, over the network, from 140
    try:
        version = _get(DORM_URL, "/api/version", timeout=20)
    except Exception as ex:
        return False, ("the dorm endpoint %s did not answer "
                       "/api/version from 140: %s: %s"
                       % (DORM_URL, type(ex).__name__, ex))
    got = version.get("version")
    if got != WANTED_VERSION:
        return False, ("the dorm serves Ollama %r, but the gap names %r"
                       % (got, WANTED_VERSION))
    lines.append("the dorm answers /api/version with %s" % got)

    # 2. the models
    try:
        tags = _get(DORM_URL, "/api/tags", timeout=20)
    except Exception as ex:
        return False, ("the dorm endpoint %s did not answer /api/tags: %s: %s"
                       % (DORM_URL, type(ex).__name__, ex))
    names = sorted(m.get("name", "") for m in (tags.get("models") or []))
    missing = [m for m in WANTED_MODELS if m not in names]
    if missing:
        return False, ("the dorm does not serve %s; it serves %s"
                       % (", ".join(missing), ", ".join(names)))
    lines.append("the dorm serves %d model(s): %s" % (len(names),
                                                      ", ".join(names)))

    # 3. the endpoint is a TAILSCALE address of a tailnet peer, and
    #    that peer is online.  A LAN address or 127.0.0.1 would answer
    #    the health check too, and would NOT be the deployment the gap
    #    describes.
    peers = _tailscale_peers()
    if peers is None:
        return False, ("tailscale status is not readable on this host, so "
                       "the deployment's Tailscale path cannot be "
                       "MEASURED")
    match = peer_for(DORM_HOST, peers)
    if match is None:
        return False, ("the dorm address %s is not a tailnet peer on this "
                       "host, so the deployment is not reachable over "
                       "Tailscale" % DORM_HOST)
    lines.append("%s is a tailnet peer (%s), so the path is Tailscale"
                 % (DORM_HOST, match[0]))

    # 4. the client's DEFAULT endpoint is the deployed one, so the
    #    gap's acceptance criterion ("tools/local_model.py --health
    #    answering from 140") passes with no --url.
    rc, out = run([sys.executable, TOOL, "--health"], timeout=90)
    if rc != 0:
        return False, ("tools/local_model.py --health with no --url did "
                       "not answer from 140:\n%s" % out[:600])
    if DORM_URL not in out:
        return False, ("the default health check answered for a different "
                       "endpoint than the deployed one:\n%s" % out[:600])
    lines.append("tools/local_model.py --health answers from 140 with no "
                 "--url, against %s" % DORM_URL)

    # 5. the endpoint actually SERVES a completion -- a port that is
    #    open but serves no model proves nothing.
    argv = [sys.executable, TOOL, "--model", "qwen2.5:0.5b",
            "--ask", "What is 2+2? Answer with just the number.",
            "--num-predict", "16", "--timeout", "180", "--retries", "1",
            "--json"]
    rc, out = run(argv, timeout=300)
    if rc != 0:
        return False, ("the dorm did not complete a /api/chat from 140:\n%s"
                       % out[:800])
    try:
        rec = json.loads(out)
    except ValueError:
        return False, ("the chat answer is not JSON:\n%s" % out[:800])
    if "4" not in (rec.get("response") or ""):
        return False, ("the dorm model answered 2+2 wrongly: %r"
                       % (rec.get("response") or "")[:200])
    lines.append("the dorm completed a /api/chat from 140 and answered "
                 "2+2 correctly (%s tok/s)"
                 % rec.get("meta", {}).get("tok_per_s"))

    return True, "\n".join(lines)


# --------------------------------------------------------------- item 2

def dorm_deployment_has_teeth():
    """The deployment checks must be able to fail."""
    lines = []
    tmp = tempfile.mkdtemp(prefix="w14-dorm-teeth-")
    try:
        src = open(TOOL).read()

        # TEETH 1: the DEFAULT endpoint reverted to the dead local
        # address -> the gap's acceptance criterion ("--health
        # answering from 140", with no --url) fails.  The control is
        # the unmutated client, which passes it.
        old = 'DEFAULT_URL = "%s"' % DORM_URL
        if old not in src:
            return False, ("the client's default endpoint is not the "
                           "dorm's %s -- the deployment is not wired in"
                           % DORM_URL)
        path = os.path.join(tmp, "local_model_local.py")
        with open(path, "w") as fh:
            fh.write(src.replace(old, 'DEFAULT_URL = '
                                       '"http://127.0.0.1:11434"', 1))
        rc, out = run([sys.executable, path, "--health"], timeout=90)
        if rc == 0:
            return False, ("teeth 1: with the default endpoint reverted "
                           "to the dead local address, the health check "
                           "still answered -- the mutation does not bite:\n%s"
                           % out[:400])
        rc, out = run([sys.executable, TOOL, "--health"], timeout=90)
        if rc != 0:
            return False, ("teeth 1 control: the unmutated client did not "
                           "pass its own health check:\n%s" % out[:400])
        lines.append("teeth 1: the default endpoint is the deployed one, "
                     "and a client pointed at the dead local address "
                     "fails the acceptance check")

        # TEETH 2: the PEER LOOKUP is replaced by a lookup of a
        # constant that is not in the peer list -> the reachability
        # claim would be satisfied by an address that is NOT a tailnet
        # peer.  A LAN address or 127.0.0.1 answers the health check
        # just as well and would pass such a check, so the check has
        # to be shown able to REJECT.
        #
        # The mutated copy is a COPY in a temp dir, never the shared
        # tree, and it is imported rather than run as a script so the
        # pure function can be called directly.
        here = os.path.abspath(__file__)
        src2 = open(here).read()
        old2 = "if address in ips:"
        if old2 not in src2:
            return False, ("teeth 2: the peer-lookup mutation target %r "
                           "is not in the test" % old2)
        peers = _tailscale_peers()
        if peers is None:
            return False, ("tailscale status is not readable on this "
                           "host, so the reachability tooth cannot be "
                           "MEASURED")
        mutated = src2.replace(old2, "if '100.255.255.254' in ips:", 1)
        mpath = os.path.join(tmp, "dorm_mutated.py")
        with open(mpath, "w") as fh:
            fh.write(mutated)
        spec = importlib.util.spec_from_file_location("dorm_mutated", mpath)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["dorm_mutated"] = mod
        spec.loader.exec_module(mod)
        if mod.peer_for(DORM_HOST, peers) is not None:
            return False, ("teeth 2: with the peer lookup replaced by a "
                           "constant that is not a peer, the mutated check "
                           "still found a peer -- the mutation does not "
                           "bite")
        peer_for(DORM_HOST, peers)
        if peer_for(DORM_HOST, peers) is None:
            return False, ("teeth 2 control: the unmutated lookup did not "
                           "find the dorm in the peer list")
        # and a LAN address must be REJECTED by the unmutated lookup
        if peer_for("192.168.1.10", peers) is not None:
            return False, ("teeth 2 control: the unmutated lookup found a "
                           "peer for an address that is not one")
        lines.append("teeth 2: the reachability check resolves the dorm "
                     "from the tailnet peer list, and a lookup that "
                     "resolves it from a constant (or accepts a LAN "
                     "address) is caught")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return True, "\n".join(lines)


def register(item):
    item("infra.dorm.model.host.deployed", "INFRA",
         "the dorm model host is DEPLOYED and MEASURED from 140: Ollama "
         "0.40.19 answers /api/version and /api/tags over Tailscale, the "
         "address is a tailnet peer, tools/local_model.py --health "
         "answers from 140 with no --url, and the endpoint completes a "
         "real /api/chat",
         dorm_endpoint_deployed)
    item("infra.dorm.model.host.has.teeth", "INFRA",
         "the deployment checks can FAIL: a client whose default "
         "endpoint is reverted to the dead local address fails the "
         "acceptance check, and a reachability check that resolves the "
         "dorm from a constant instead of the tailnet peer list is "
         "caught",
         dorm_deployment_has_teeth)
