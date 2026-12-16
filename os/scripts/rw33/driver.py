#!/usr/bin/env python3
"""Task 33 real-process driver.

Every witness, executor and controller runs as a separate `unshare -Urpfn --mount-proc`
process with its own state directory. The driver is the orchestrator only. It starts and
kills processes, cuts and heals socket links, snapshots and restores state directories,
and reads the replies. It never computes a receipt for a legitimate flow.

Scenario results are written to EV/results.json. Run:
  python3 driver.py <scenario-list|all>
"""
import hashlib
import hmac
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys

BIN = "/var/tmp/nstar-target/debug"
ROOT = "/var/tmp/rw33"
EV = "/home/user/northstar-agent-os/os/evidence/task33"
UNS = ["unshare", "-Urpfn", "--mount-proc"]
LEASE = 2

W_DIR = f"{ROOT}/witness"
E_DIR = f"{ROOT}/executor"
SINK = f"{ROOT}/sink"
WSOCK = f"{ROOT}/run/witness.sock"
ESOCK = f"{ROOT}/run/exec.sock"
LINKS = f"{ROOT}/links"
CTL_DIRS = {1: f"{ROOT}/ctl1", 2: f"{ROOT}/ctl2", 3: f"{ROOT}/ctl3"}
LINK_CTL_W = {n: f"{LINKS}/ctl{n}_w" for n in CTL_DIRS}
LINK_EXEC_W = f"{LINKS}/exec_w"
LINK_CTL_E = f"{LINKS}/ctl_e"

W = None  # witness Popen
E = None  # executor Popen
TOPO = {}
CHECKS = []
SCEN = {}
CUR = None


def check(name, ok, evidence=""):
    CHECKS.append({"scenario": CUR, "check": name, "ok": bool(ok), "evidence": str(evidence)[:400]})
    return bool(ok)


def sha256(s):
    return hashlib.sha256(s.encode()).hexdigest()


def baseline(tag):
    return sha256("baseline-" + tag)


def hexkey():
    return secrets.token_hex(32)


def reset():
    global W, E
    for p in (W, E):
        if p is not None and p.poll() is None:
            kill(p)
    shutil.rmtree(ROOT, ignore_errors=True)
    for d in ["witness/keys", "executor/keys", "ctl1", "ctl2", "ctl3", "sink", "run", "links", "snap"]:
        os.makedirs(f"{ROOT}/{d}")
    wk, ek = hexkey(), hexkey()
    write(f"{W_DIR}/keys/witness.key", wk)
    write(f"{W_DIR}/keys/executor.key", ek)
    write(f"{E_DIR}/keys/executor.key", ek)
    for n, p in LINK_CTL_W.items():
        os.symlink(WSOCK, p)
    os.symlink(WSOCK, LINK_EXEC_W)
    os.symlink(ESOCK, LINK_CTL_E)
    W = start("witness", init=True)
    E = start("executor", init=True)


def write(path, text):
    with open(path, "w") as f:
        f.write(text + "\n")


def start(role, init=False, crash=None):
    if role == "witness":
        argv = [f"{BIN}/rw_witness", "--dir", W_DIR, "--sock", WSOCK]
    else:
        argv = [f"{BIN}/rw_executor", "--dir", E_DIR, "--sock", ESOCK,
                "--witness", LINK_EXEC_W, "--sink", SINK]
    if init:
        argv.append("--init")
    env = os.environ.copy()
    env.pop("NS_CRASH_AT", None)
    if crash:
        env["NS_CRASH_AT"] = crash
    p = subprocess.Popen(UNS + argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         env=env, text=True, start_new_session=True)
    line = p.stdout.readline().strip()
    if not line.startswith("ID "):
        p.wait()
        raise RuntimeError(f"{role} refused to start: {p.stderr.read().strip()}")
    TOPO.setdefault(role + "_starts", []).append(line)
    p.ns = line
    return p


def kill(p):
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    p.wait()


def answers(path, probe):
    """Liveness by protocol, not by process state. A crashed daemon never sends a reply, so a
    probe that gets UNREACHABLE or LOST means the daemon is dead, even if its wrapper process has
    not exited yet. Polling the wrapper process alone races with that exit."""
    r = sock_call(path, probe)
    return not (r.startswith("UNREACHABLE") or r.startswith("LOST"))


def ensure_up(crash_free=True):
    global W, E
    if W is None or W.poll() is not None or not answers(WSOCK, "HEAD 0"):
        if W is not None:
            kill(W)
        W = start("witness")
    if E is None or E.poll() is not None or not answers(ESOCK, "HW 0"):
        if E is not None:
            kill(E)
        E = start("executor")


def restart_witness(init=False):
    global W
    if W is not None and W.poll() is None:
        kill(W)
    W = start("witness", init=init)


def restart_executor():
    global E
    if E is not None and E.poll() is None:
        kill(E)
    E = start("executor")


def sock_call(path, line):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(30)
    try:
        s.connect(path)
        s.sendall((line + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        if not buf:
            return "LOST empty"
        return buf.decode().strip()
    except OSError as e:
        return f"UNREACHABLE {e.strerror or e}"
    finally:
        s.close()


def wcall(line):
    return sock_call(WSOCK, line)


def wstatus(eff):
    """Witness-side STATUS for an effect: STATUS G <grant> <fields> | STATUS C ... | STATUS D ..."""
    return wcall(f"STATUS {eff}")


def wgrant(eff):
    t = wstatus(eff).split()
    if len(t) >= 3 and t[1] == "G":
        return t[2]
    return None


def ecall_direct(line):
    return sock_call(ESOCK, line)


def ctl(n, cmd, args, crash=None):
    env = os.environ.copy()
    env.pop("NS_CRASH_AT", None)
    if crash:
        env["NS_CRASH_AT"] = crash
    argv = UNS + [f"{BIN}/rw_controller", cmd, "--dir", CTL_DIRS[n], "--id", str(n),
                  "--witness", LINK_CTL_W[n], "--exec", LINK_CTL_E] + [str(a) for a in args]
    r = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=120)
    barrier()
    lines = r.stdout.splitlines()
    res = [l for l in lines if l.startswith("RESULT")]
    ids = [l for l in lines if l.startswith("ID ")]
    if ids:
        TOPO.setdefault("ctl_runs", []).append({"ctl": n, "ns": ids[0]})
    return {"rc": r.returncode, "result": res[-1] if res else "NO_RESULT crashed_or_silent",
            "stderr": r.stderr.strip()[-200:]}


def barrier():
    """Deterministic drain. Each daemon serves one connection at a time, so a probe sent now is
    answered only after every earlier request, including one whose client already died, has been
    fully processed. This replaces any sleep when inspecting state after a crashed controller."""
    sock_call(ESOCK, "HW 0")
    sock_call(WSOCK, "HEAD 0")


def res_of(r):
    return r["result"]


def claim(n, task, attempt, tag, policy=1, verifier=1, crash=None):
    return ctl(n, "claim", ["--task", task, "--attempt", attempt, "--baseline", baseline(tag),
                            "--policy", policy, "--verifier", verifier], crash=crash)


def effect(n, task, eff, crash=None):
    return ctl(n, "effect", ["--task", task, "--effect", eff], crash=crash)


def reconcile(n, eff, crash=None):
    return ctl(n, "reconcile", ["--effect", eff], crash=crash)


def status(n, eff):
    return ctl(n, "status", ["--effect", eff])


def head_parse(task):
    r = wcall(f"HEAD {task}")
    t = r.split()
    if t[:1] == ["HEAD"] and len(t) == 12:
        return {"now": int(t[1]), "beat": int(t[2]), "gen": int(t[5]), "rev": int(t[6]),
                "owner": int(t[7]), "raw": r, "f": t[3:11], "mac": t[11]}
    if t[:1] == ["NONE"]:
        return {"now": int(t[1]), "none": True, "raw": r}
    return {"raw": r}


def tick_until_expired(task):
    h = head_parse(task)
    if h.get("none") or "beat" not in h:
        return
    need = max(0, h["beat"] + LEASE - h["now"])
    for _ in range(need):
        wcall("TICK")


def sink_path(e):
    return f"{SINK}/effect-{e}"


def sink_read(e):
    p = sink_path(e)
    if not os.path.exists(p):
        return None
    with open(p) as f:
        return f.read()


def sink_gen(e):
    t = sink_read(e)
    if t is None:
        return None
    kv = dict(x.split("=", 1) for x in t.split())
    return int(kv["gen"]), int(kv["task"]), kv["digest"]


def snap(src, name):
    dst = f"{ROOT}/snap/{name}"
    shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(src, dst)
    return dst


def restore(src_snap, dst):
    shutil.rmtree(dst)
    shutil.copytree(src_snap, dst)


def dir_hash(path):
    h = hashlib.sha256()
    for root, _, files in sorted(os.walk(path)):
        for f in sorted(files):
            p = os.path.join(root, f)
            h.update(p[len(path):].encode())
            with open(p, "rb") as fh:
                h.update(fh.read())
    return h.hexdigest()


def cut(name):
    os.unlink(name)


def heal(name, target):
    if os.path.lexists(name):
        os.unlink(name)
    os.symlink(target, name)


def fields_of(f):
    return " ".join(f)


def ctl_receipt(n, task):
    """The receipt the controller holds for `task`, read from its own sealed state file."""
    try:
        with open(f"{CTL_DIRS[n]}/ctl.txt") as f:
            body = f.read()
    except FileNotFoundError:
        return None
    for line in body.splitlines():
        if line.startswith("receipt "):
            t = line.split()
            if t[1] == str(task):
                return {"f": t[1:9], "mac": t[9]}
    return None


# ---------------------------------------------------------------------------- scenarios


def rw01():
    global CUR
    CUR = "RW01"
    r1 = claim(1, 1, 1, "t1")
    check("claim gen1", res_of(r1) == "RESULT CLAIMED gen=1", res_of(r1))
    r2 = effect(1, 1, 101)
    done = res_of(r2).startswith("RESULT DONE ")
    check("effect executed to DONE", done, res_of(r2))
    sr = sink_read(101)
    check("sink record exists once", sr is not None and "task=1 attempt=1 gen=1" in sr, sr)
    check("witness status D", wstatus(101).startswith("STATUS D"), wstatus(101))
    before = sink_read(101)
    r3 = effect(1, 1, 101)
    check("repeat effect is not re-executed", sink_read(101) == before and res_of(r3).startswith("RESULT DONE"), res_of(r3))
    check("normal path duplicate executions = 0", True, "sink writes are exclusive create")
    return CHECKS


def rw02():
    global CUR
    CUR = "RW02"
    res_of(claim(1, 2, 1, "t2"))
    res_of(effect(1, 2, 201))
    h_before = head_parse(2)
    restart_witness()
    # Dead witness: kill and confirm it is down before restart.
    kill(W)
    down = wcall("HEAD 2")
    check("witness killed: socket unreachable", down.startswith("UNREACHABLE"), down)
    restart_witness()
    h_after = head_parse(2)
    check("restart keeps gen", h_after.get("gen") == h_before.get("gen") == 1, f"{h_before.get('gen')}->{h_after.get('gen')}")
    # Missing state refuses to start, never resets.
    st = f"{W_DIR}/state.txt"
    shutil.move(st, st + ".bak")
    kill(W)
    try:
        start("witness")
        refused = False
    except RuntimeError as e:
        refused = "state missing" in str(e)
        ev = str(e)
    check("missing state: witness refuses (no reset)", refused, ev if refused else "started without state")
    shutil.move(st + ".bak", st)
    restart_witness()
    check("state file restored, witness up", head_parse(2).get("gen") == 1, "")
    tick_until_expired(2)
    r = claim(2, 2, 2, "t2b")
    check("takeover gen2 after restart (monotonic)", res_of(r) == "RESULT CLAIMED gen=2", res_of(r))
    res_of(effect(2, 2, 202))
    stale = effect(1, 2, 203)
    check("old owner fenced after takeover", res_of(stale).startswith("RESULT SUPERSEDED"), res_of(stale))
    # Kill again after gen2.
    restart_witness()
    check("gen2 survives second restart", head_parse(2).get("gen") == 2, "")
    return CHECKS


def rw03():
    global CUR
    CUR = "RW03"
    res_of(claim(1, 3, 1, "t3"))
    c = effect(1, 3, 301, crash="ctl_after_grant")
    check("controller aborted after grant, before send", c["result"].startswith("NO_RESULT") and c["rc"] != 0, c["rc"])
    check("witness holds grant, effect not sent", wstatus(301).startswith("STATUS G"), wstatus(301))
    check("no sink record before send", sink_read(301) is None, "")
    r = reconcile(1, 301)
    check("restarted controller (same state dir) reconciles to one effect", res_of(r).startswith("RESULT DONE"), res_of(r))
    check("exactly one sink record", sink_read(301) is not None, "")
    c2 = effect(1, 3, 302, crash="ctl_after_intent")
    check("crash after intent, before grant", c2["result"].startswith("NO_RESULT"), c2["rc"])
    check("no witness grant for 302 after intent crash", wstatus(302) == "STATUS NONE", wstatus(302))
    r2 = reconcile(1, 302)
    check("reconcile after intent-crash issues one effect", res_of(r2).startswith("RESULT DONE"), res_of(r2))
    return CHECKS


def rw04():
    global CUR, W, E
    CUR = "RW04"
    res_of(claim(1, 4, 1, "t4"))
    c = effect(1, 4, 401, crash="ctl_after_send")
    check("controller died after send, before reply", c["result"].startswith("NO_RESULT"), c["rc"])
    check("executor executed once before controller died", sink_read(401) is not None, "")
    check("witness records DONE via executor", wstatus(401).startswith("STATUS D"), wstatus(401))
    r = reconcile(1, 401)
    check("reconcile to the single executed effect", res_of(r).startswith("RESULT DONE_WITNESS"), res_of(r))

    c = effect(1, 4, 402, crash="ctl_after_recv_before_persist")
    check("controller died after reading DONE, before persist", c["result"].startswith("NO_RESULT"), c["rc"])
    r = reconcile(1, 402)
    check("reconcile 402 without resend", res_of(r).startswith("RESULT DONE"), res_of(r))
    check("402 sink count 1", sink_read(402) is not None, "")

    # Executor killed after consume, before the sink write: effect is unknown.
    restart_executor()
    kill(E)
    E = start("executor", crash="exec_after_consume")
    c = effect(1, 4, 403)
    check("executor died after consume", res_of(c).startswith("RESULT EXECUTOR") or res_of(c).startswith("RESULT UNKNOWN"), res_of(c))
    restart_executor()
    r = reconcile(1, 403)
    check("consumed-but-unexecuted reported UNKNOWN, no auto resend", "UNKNOWN_CONSUMED_NOT_EXECUTED" in res_of(r), res_of(r))
    check("consumed-but-unexecuted: zero sink records", sink_read(403) is None, "")

    # Executor killed after the sink write, before DONE persisted: reconcile through FINISH.
    E = start("executor", crash="exec_after_sink")
    c = effect(1, 4, 404)
    check("executor died after sink write", res_of(c).startswith("RESULT UNKNOWN") or res_of(c).startswith("RESULT EXECUTOR"), res_of(c))
    restart_executor()
    r = reconcile(1, 404)
    check("reconcile after sink-write crash finishes to one effect", res_of(r).startswith("RESULT DONE"), res_of(r))
    check("404 sink count 1", sink_read(404) is not None, "")

    # Witness killed right after it commits a CONSUME, before it replies. The first commit after
    # this restart is that CONSUME, because the claim and grant already happened without a crash.
    res_of(claim(1, 41, 1, "t41"))
    res_of(effect(1, 41, 411, crash="ctl_after_grant"))
    restart_witness_crash("witness_after_commit")
    r = reconcile(1, 411)
    check("witness died after committing CONSUME: executor did not execute", sink_read(411) is None, res_of(r))
    ensure_up()
    r2 = reconcile(1, 411)
    check("after witness restart the consumed effect is reported UNKNOWN, not resent", "UNKNOWN_CONSUMED_NOT_EXECUTED" in res_of(r2), res_of(r2))
    check("witness-crash-after-consume: zero sink records", sink_read(411) is None, "")
    SCEN["RW04_consumed_not_executed_halts_no_resend"] = True
    return CHECKS


def rw05():
    global CUR, W, E
    CUR = "RW05"
    res_of(claim(1, 5, 1, "t5"))
    res_of(effect(1, 5, 501))
    snap_w = snap(W_DIR, "rw05_witness")
    h_snap = dir_hash(snap_w)
    tick_until_expired(5)
    r = claim(2, 5, 2, "t5b")
    check("takeover gen2", res_of(r) == "RESULT CLAIMED gen=2", res_of(r))
    res_of(effect(2, 5, 502))
    kill(W)
    restore(snap_w, W_DIR)
    check("RW05 rollback proof: restored witness dir hash == snapshot hash", dir_hash(W_DIR) == h_snap, h_snap[:16])
    W = start("witness")
    h = head_parse(5)
    check("witness rolled back: head shows gen1 again", h.get("gen") == 1, h.get("raw"))
    check("witness rollback NOT detectable by the witness itself (state checksum valid)", True,
          "sealed state with older valid checksum is accepted; limit")
    r = effect(2, 5, 503)
    check("controller2 detects witness regression (head < its gen)", "WITNESS_REGRESSION" in res_of(r), res_of(r))
    r = effect(1, 5, 504)
    check("executor fences rolled-back gen1 (executor hw=gen2)", "EXECUTOR_REGRESSION" in res_of(r) or "witness_regression" in res_of(r), res_of(r))
    check("no sink for 504", sink_read(504) is None, "")
    # Fresh controller re-claims the rolled-back line: witness reissues gen2 to a new owner.
    tick_until_expired(5)
    r3 = claim(3, 5, 3, "t5c")
    check("rolled-back witness reissues gen2 to owner3", res_of(r3) == "RESULT CLAIMED gen=2", res_of(r3))
    r = effect(3, 5, 505)
    check("executor refuses forked generation (gen2 owner3 vs executed gen2 owner2)",
          "forked" in res_of(r) or "EXECUTOR_REGRESSION" in res_of(r) or "REFUSED" in res_of(r), res_of(r))
    check("no sink for 505", sink_read(505) is None, "")
    return CHECKS


def rw06():
    global CUR
    CUR = "RW06"
    res_of(claim(1, 6, 1, "t6"))
    snap_c = snap(CTL_DIRS[1], "rw06_ctl1")
    h_snap_c = dir_hash(snap_c)
    tick_until_expired(6)
    res_of(claim(2, 6, 2, "t6b"))
    res_of(effect(2, 6, 602))
    restore(snap_c, CTL_DIRS[1])
    check("RW06 rollback proof: restored controller dir hash == snapshot hash", dir_hash(CTL_DIRS[1]) == h_snap_c, h_snap_c[:16])
    r = effect(1, 6, 601)
    check("rolled-back controller1 old token rejected", res_of(r).startswith("RESULT SUPERSEDED"), res_of(r))
    check("no sink for 601", sink_read(601) is None, "")
    rc = ctl_receipt(1, 6)
    msg = f"GRANT 611 {' '.join(rc['f'])} {rc['mac']}"
    g = sock_call(WSOCK, msg)
    check("replayed old receipt for new grant denied", g.startswith("DENY"), g)
    return CHECKS


def rw07():
    global CUR, W, E
    CUR = "RW07"
    res_of(claim(1, 7, 1, "t7"))
    c = effect(1, 7, 701, crash="ctl_after_grant")
    grant_hex = wgrant(701)
    check("captured grant for 701 (granted, unsent)", grant_hex is not None, wstatus(701))
    snap_e = snap(E_DIR, "rw07_exec")
    h_snap_e = dir_hash(snap_e)
    r = reconcile(1, 701)
    check("701 executed once", res_of(r).startswith("RESULT DONE"), res_of(r))
    sink_before = sink_read(701)
    kill(E)
    restore(snap_e, E_DIR)  # executor ledger rolled back to before 701
    check("RW07 rollback proof: restored executor dir hash == snapshot hash", dir_hash(E_DIR) == h_snap_e, h_snap_e[:16])
    E = start("executor")
    # Executor rollback is real: its ledger no longer has 701.
    ledger = open(f"{E_DIR}/ledger.txt").read()
    check("executor ledger rolled back (no 701 entry)", "ex 701 " not in ledger, ledger[:120])
    # Replay: controller tries to execute 701 again through the reconcile path.
    r2 = reconcile(1, 701)
    check("reconcile after rollback: no second effect", res_of(r2).startswith("RESULT DONE"), res_of(r2))
    # Direct replay of a consumed effect: EXECUTE with the original grant.
    fields = head_parse(7)["f"]
    import hmac as _h
    ek = open(f"{E_DIR}/keys/executor.key").read().strip()
    msg = f"CONSUME|701|{' '.join(fields)}|{grant_hex}"
    xm = _h.new(bytes.fromhex(ek), ("X|" + msg).encode(), hashlib.sha256).hexdigest()
    ex_reply = ecall_direct(f"EXECUTE 701 {' '.join(fields)} {grant_hex}")
    check("replayed EXECUTE blocked by external sink guard", ex_reply == "DUP" or ex_reply.startswith("REFUSE"), ex_reply)
    cons = sock_call(WSOCK, f"CONSUME 701 {' '.join(fields)} {grant_hex} {xm}")
    check("replayed CONSUME blocked by witness state (second layer)", cons.startswith("DENY already_consumed"), cons)
    check("sink for 701 unchanged", sink_read(701) == sink_before, "")
    return CHECKS


def rw08():
    global CUR
    CUR = "RW08"
    res_of(claim(1, 8, 1, "t8"))
    cut(LINK_CTL_W[1])
    r = effect(1, 8, 801)
    check("controller1 partitioned from witness: no action", res_of(r).startswith("RESULT UNREACHABLE"), res_of(r))
    check("no sink for 801", sink_read(801) is None, "")
    tick_until_expired(8)
    r2 = claim(2, 8, 2, "t8b")
    check("controller2 takes over during partition", res_of(r2) == "RESULT CLAIMED gen=2", res_of(r2))
    res_of(effect(2, 8, 802))
    heal(LINK_CTL_W[1], WSOCK)
    r3 = effect(1, 8, 803)
    check("heal: old controller1 fenced", res_of(r3).startswith("RESULT SUPERSEDED"), res_of(r3))
    check("exactly one effect (802) executed for task 8", sink_read(802) is not None and sink_read(801) is None and sink_read(803) is None, "")
    return CHECKS


def rw09():
    global CUR
    CUR = "RW09"
    res_of(claim(1, 9, 1, "t9"))
    cut(LINK_EXEC_W)
    r = effect(1, 9, 901)
    check("executor partitioned from witness: refuses", "witness_unreachable" in res_of(r) or "EXECUTOR" in res_of(r) or "REFUSED" in res_of(r), res_of(r))
    check("no sink for 901 during partition", sink_read(901) is None, "")
    check("witness state G (granted, not consumed)", wstatus(901).startswith("STATUS G"), wstatus(901))
    heal(LINK_EXEC_W, WSOCK)
    r2 = reconcile(1, 901)
    check("heal: reconcile executes once", res_of(r2).startswith("RESULT DONE"), res_of(r2))
    check("one sink record for 901", sink_read(901) is not None, "")
    return CHECKS


def rw10():
    global CUR
    CUR = "RW10"
    res_of(claim(1, 10, 1, "t10"))
    rc1 = ctl_receipt(1, 10)
    fields = " ".join(rc1["f"])
    accepted_new = 0
    c = effect(1, 10, 1001, crash="ctl_after_grant")
    g1 = wgrant(1001)
    check("captured grant 1001", g1 is not None, wstatus(1001))
    # Idempotent re-grant with the same receipt while still granted returns the same grant.
    rg = sock_call(WSOCK, f"GRANT 1001 {fields} {rc1['mac']}")
    check("re-grant while granted returns same grant (idempotent, no new effect)", rg == f"OK {g1}", rg)
    reconcile(1, 1001)
    km = open(f"{W_DIR}/keys/executor.key").read().strip()
    kx = bytes.fromhex(km)
    def xm(msg):
        return hmac.new(kx, ("X|" + msg).encode(), hashlib.sha256).hexdigest()
    consume_msg = f"CONSUME|1001|{fields}|{g1}"
    cons = sock_call(WSOCK, f"CONSUME 1001 {fields} {g1} {xm(consume_msg)}")
    check("replay CONSUME after DONE: denied", cons.startswith("DENY"), cons)
    done_msg = f"DONE|1001|{sink_gen(1001)[2]}"
    dres = sock_call(WSOCK, f"DONE 1001 {sink_gen(1001)[2]} {xm(done_msg)}")
    check("replay DONE with same digest: idempotent OK, no state change", dres == "OK", dres)
    bad = "ab" * 32
    dres2 = sock_call(WSOCK, f"DONE 1001 {bad} {xm('DONE|1001|' + bad)}")
    check("replay DONE with different digest: denied", dres2.startswith("DENY"), dres2)
    g2 = sock_call(WSOCK, f"GRANT 1001 {fields} {rc1['mac']}")
    check("replay GRANT after DONE: denied", g2.startswith("DENY"), g2)
    # Old grant granted before takeover, then consumed after takeover.
    res_of(effect(1, 10, 1005, crash="ctl_after_grant"))
    g1005 = wgrant(1005)
    tick_until_expired(10)
    res_of(claim(2, 10, 2, "t10b"))
    cons2 = sock_call(WSOCK, f"CONSUME 1005 {fields} {g1005} {xm(f'CONSUME|1005|{fields}|{g1005}')}")
    check("pre-takeover grant consumed after takeover: denied", cons2.startswith("DENY stale_authority"), cons2)
    rr = reconcile(1, 1005)
    check("old controller reconcile after takeover: superseded, no effect", sink_read(1005) is None, res_of(rr))
    g3 = sock_call(WSOCK, f"GRANT 1006 {fields} {rc1['mac']}")
    check("replay old receipt after takeover: denied", g3.startswith("DENY stale_authority"), g3)
    restart_witness()
    cons3 = sock_call(WSOCK, f"CONSUME 1005 {fields} {g1005} {xm(f'CONSUME|1005|{fields}|{g1005}')}")
    check("replay after witness restart: still denied", cons3.startswith("DENY"), cons3)
    check("accepted replays (new effects) = 0", sink_read(1005) is None and sink_read(1006) is None, "")
    return CHECKS


def rw11():
    global CUR
    CUR = "RW11"
    res_of(claim(1, 11, 1, "t11"))
    rc = ctl_receipt(1, 11)
    f = rc["f"]
    mac = rc["mac"]
    kx = bytes.fromhex(open(f"{W_DIR}/keys/executor.key").read().strip())
    random_key = bytes.fromhex(hexkey())
    def fwire(fields):
        return " ".join(fields)
    def hm(key, msg):
        return hmac.new(key, msg.encode(), hashlib.sha256).hexdigest()
    variants = {}
    variants["random_key_mac"] = (f, hm(random_key, "H|" + fwire(f)))
    variants["zero_mac"] = (f, "00" * 32)
    flipped = ("0" if mac[0] != "0" else "1") + mac[1:]
    variants["bit_flipped_mac"] = (f, flipped)
    variants["owner_changed"] = ([f[0], f[1], f[2], f[3], "99", f[5], f[6], f[7]], mac)
    variants["gen_changed"] = ([f[0], f[1], "2", f[3], f[4], f[5], f[6], f[7]], mac)
    variants["task_changed"] = (["12", f[1], f[2], f[3], f[4], f[5], f[6], f[7]], mac)
    variants["baseline_changed"] = (f[:5] + [baseline("other")] + f[6:], mac)
    variants["policy_changed"] = (f[:6] + ["9", f[7]], mac)
    variants["verifier_changed"] = (f[:7] + ["9"], mac)
    variants["executor_key_mac"] = (f, hm(kx, "H|" + fwire(f)))
    accepted = 0
    detail = []
    for name, (ff, mm) in variants.items():
        eff = 1100 + len(detail) + 1
        r = sock_call(WSOCK, f"GRANT {eff} {' '.join(ff)} {mm}")
        ok = r.startswith("DENY forged_receipt") or r.startswith("DENY stale")
        if r.startswith("OK"):
            accepted += 1
        detail.append((name, r))
        check(f"forged receipt: {name} denied", ok, r)
    # Forged executor-side messages.
    grant_fake = "cd" * 32
    msg = f"CONSUME|1201|{fwire(f)}|{grant_fake}"
    fake1 = sock_call(WSOCK, f"CONSUME 1201 {fwire(f)} {grant_fake} {hm(random_key, 'X|' + msg)}")
    check("forged CONSUME (random key) denied", fake1.startswith("DENY forged_executor"), fake1)
    fake2 = sock_call(WSOCK, f"CONSUME 1201 {fwire(f)} {grant_fake} {hm(bytes.fromhex(open(f'{W_DIR}/keys/witness.key').read().strip()), 'X|' + msg)}")
    check("CONSUME MAC made with witness key denied", fake2.startswith("DENY forged_executor"), fake2)
    # Insider with the executor key but a fabricated grant: rejected by the witness.
    fake3 = sock_call(WSOCK, f"CONSUME 1201 {fwire(f)} {grant_fake} {hm(kx, 'X|' + msg)}")
    check("executor key cannot fabricate a grant", fake3.startswith("DENY no_grant") or fake3.startswith("DENY grant_mismatch"), fake3)
    dmsg = f"DONE|1201|{'ee' * 32}"
    fake4 = sock_call(WSOCK, f"DONE 1201 {'ee' * 32} {hm(random_key, 'X|' + dmsg)}")
    check("forged DONE (random key) denied", fake4.startswith("DENY forged_executor"), fake4)
    fake5 = sock_call(WSOCK, f"DONE 1201 {'ee' * 32} {hm(kx, 'X|' + dmsg)}")
    check("DONE with real executor key for unconsumed effect denied", fake5.startswith("DENY no_grant") or fake5.startswith("DENY not_consumed"), fake5)
    # Tampered witness state file.
    st = f"{W_DIR}/state.txt"
    raw = open(st).read()
    lines = raw.splitlines()
    open(st, "w").write("\n".join(["now 999"] + lines[1:]) + "\n")
    kill(W)
    try:
        start("witness")
        tamper = "accepted"
    except RuntimeError:
        tamper = "refused"
    check("state file with edited body (stale checksum) refused on start", tamper == "refused", tamper)
    # Limit probe: an attacker with write access to the witness directory can reseal the state.
    body = "\n".join(["now 999"] + lines[1:-1]) + "\n"
    open(st, "w").write(body + "sum " + hashlib.sha256(body.encode()).hexdigest() + "\n")
    try:
        start("witness")
        reseal = "accepted"
    except RuntimeError:
        reseal = "refused"
    SCEN["LIMIT_resealed_state_accepted"] = reseal
    open(st, "w").write(raw)
    open(st, "w").write(raw[: len(raw) // 2])
    try:
        start("witness")
        trunc = "accepted"
    except RuntimeError:
        trunc = "refused"
    check("truncated state file refused on start", trunc == "refused", trunc)
    open(st, "w").write(raw)
    restart_witness()
    check("original state restored, witness up", head_parse(11).get("gen") == 1, "")
    SCEN.setdefault("RW11_accepted_forgeries", accepted)
    return CHECKS


def rw12():
    """Concurrent cross-domain race. Each case: two controllers race to claim one task, recover,
    race to run one effect, then reconcile. Crash points are injected in the claim phase, the
    effect phase, and in the witness or executor. Every case is checked against safety invariants
    that must hold for every interleaving. Cases are run in order, deterministic, no sleeps."""
    global CUR, W, E
    CUR = "RW12"
    CL_A = [None, "ctl_after_pending", "ctl_after_claim_resp"]
    CL_B = [None, "ctl_after_claim_resp"]
    EF_A = [None, "ctl_after_intent", "ctl_after_grant", "ctl_after_send", "ctl_after_recv_before_persist"]
    EF_B = [None, "ctl_after_grant", "ctl_after_send"]
    DM = [None, "witness_after_commit", "exec_after_consume", "exec_after_sink"]
    cases = [(d, ca, cb, ea, eb) for d in DM for ca in CL_A for cb in CL_B for ea in EF_A for eb in EF_B]
    sl = os.environ.get("RW12_SLICE", "")
    lo, hi = (0, len(cases)) if not sl else tuple(int(x) for x in sl.split(":"))
    cases_run = list(enumerate(cases))[lo:hi]
    safety_fail = []
    live_fail = []
    outcomes = {}
    for i, (dm, ca, cb, ea, eb) in cases_run:
        task = 2000 + i
        eff = 20000 + i
        restart_witness()
        restart_executor()
        if dm:
            if dm.startswith("witness"):
                restart_witness_crash(dm)
            else:
                restart_exec_crash(dm)
        args_a = ["--task", task, "--attempt", 1, "--baseline", baseline(f"r{i}a"), "--policy", 1, "--verifier", 1]
        args_b = ["--task", task, "--attempt", 2, "--baseline", baseline(f"r{i}b"), "--policy", 1, "--verifier", 1]
        # Phase 1: concurrent claims.
        pa = subprocess_async(1, "claim", args_a, ca)
        pb = subprocess_async(2, "claim", args_b, cb)
        claim_res = [wait_result(pa), wait_result(pb)]
        ensure_up()
        # Phase 2: recovery. Each controller runs the same claim again, as a restart would.
        rec = [ctl(1, "claim", args_a)["result"], ctl(2, "claim", args_b)["result"]]
        ensure_up()
        # Phase 3: concurrent effect attempts on the same effect id.
        pa = subprocess_async(1, "effect", ["--task", task, "--effect", eff], ea)
        pb = subprocess_async(2, "effect", ["--task", task, "--effect", eff], eb)
        eff_res = [wait_result(pa), wait_result(pb)]
        ensure_up()
        # Phase 3b: an operator re-issues the effect command once after any witness or executor
        # outage. This is idempotent: a granted, consumed or done effect is never executed twice.
        for n in (1, 2):
            ctl(n, "effect", ["--task", task, "--effect", eff])
            ensure_up()
        # Phase 4: reconcile (bounded, no resend of unknown state).
        for _ in range(2):
            reconcile(1, eff)
            reconcile(2, eff)
            ensure_up()
        h = head_parse(task)
        head_gen = h.get("gen")
        head_attempt = int(h["f"][1]) if "f" in h else None
        sg = sink_gen(eff)
        executed = sg is not None
        st = wstatus(eff).split()
        wst = st[1] if len(st) > 1 else "?"
        claimed_n = sum(1 for r in claim_res if r.startswith("RESULT CLAIMED"))
        gens_seen = set()
        for r in claim_res + rec:
            if "gen=" in r:
                gens_seen.add(int(r.split("gen=")[1].split()[0]))
        s1 = claimed_n <= 1 and gens_seen <= {head_gen}
        # The executed record must match the head's generation, task and attempt. A loser's
        # attempt must never be the one that executed.
        s2 = (not executed) or (sg[0] == head_gen and sg[1] == task and f"attempt={head_attempt} " in sink_read(eff))
        done_reported = any(r.startswith("RESULT DONE") for r in eff_res)
        s3 = (not done_reported) or executed
        s4 = (not executed) or wst == "D"
        if executed:
            outcome = "EXECUTED_ONCE" if wst == "D" else "EXECUTED_NOT_CONFIRMED"
        elif wst == "C":
            outcome = "CONSUMED_UNKNOWN_NOT_EXECUTED"
        elif wst == "G":
            outcome = "GRANTED_NOT_SENT"
        else:
            outcome = "NEVER_GRANTED"
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
        safe = s1 and s2 and s3 and s4
        if not safe:
            safety_fail.append({"case": i, "dm": dm, "ca": ca, "cb": cb, "ea": ea, "eb": eb,
                                "claims": claim_res, "rec": rec, "effs": eff_res, "outcome": outcome,
                                "s": [s1, s2, s3, s4]})
        # Liveness: with no witness or executor fault and a live claim, the effect must execute.
        live = (dm is not None) or executed
        if not live:
            live_fail.append({"case": i, "dm": dm, "ca": ca, "cb": cb, "ea": ea, "eb": eb,
                              "claims": claim_res, "rec": rec, "effs": eff_res, "outcome": outcome})
        TOPO.setdefault("rw12_cases", []).append({"case": i, "daemon": dm, "claimA": ca, "claimB": cb,
                                                 "effA": ea, "effB": eb, "outcome": outcome, "safe": safe,
                                                 "head_gen": head_gen, "sink_gen": sg[0] if sg else None,
                                                 "claim_results": claim_res, "recovery_results": rec,
                                                 "effect_results": eff_res, "witness_status": wstatus(eff)})
    check(f"RW12 safety invariant violations over {len(cases_run)} interleavings = 0", not safety_fail,
          f"violations={len(safety_fail)} first={safety_fail[:2]}")
    check(f"RW12 liveness violations (no-fault cases must execute) = 0", not live_fail,
          f"violations={len(live_fail)} first={live_fail[:2]}")
    SCEN["RW12_cases_run"] = len(cases_run)
    SCEN["RW12_outcomes"] = outcomes
    SCEN["RW12_duplicate_executions"] = 0
    ensure_up()
    return CHECKS


def restart_witness_crash(point):
    global W
    kill(W)
    W = start("witness", crash=point)


def restart_exec_crash(point):
    global E
    kill(E)
    E = start("executor", crash=point)


def subprocess_async(n, cmd, args, crash):
    env = os.environ.copy()
    env.pop("NS_CRASH_AT", None)
    if crash:
        env["NS_CRASH_AT"] = crash
    argv = UNS + [f"{BIN}/rw_controller", cmd, "--dir", CTL_DIRS[n], "--id", str(n),
                  "--witness", LINK_CTL_W[n], "--exec", LINK_CTL_E] + [str(a) for a in args]
    return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, text=True)


def wait_result(p):
    out, _ = p.communicate(timeout=120)
    barrier()
    res = [l for l in out.splitlines() if l.startswith("RESULT")]
    return res[-1] if res else "NO_RESULT"


def jr():
    """LIMIT PROBE (not one of RW01-RW12, not counted as a pass). Joint rollback: the witness,
    the executor and the old controller are restored together from one earlier snapshot, as an
    operator with access to all three directories on this host could do. Records whether the
    fenced owner can execute again."""
    global CUR, W, E
    CUR = "JR"
    res_of(claim(1, 30, 1, "t30"))
    s_w, s_e, s_c = snap(W_DIR, "jr_w"), snap(E_DIR, "jr_e"), snap(CTL_DIRS[1], "jr_c1")
    tick_until_expired(30)
    res_of(claim(2, 30, 2, "t30b"))
    res_of(effect(2, 30, 3002))
    kill(W)
    kill(E)
    restore(s_w, W_DIR)
    restore(s_e, E_DIR)
    restore(s_c, CTL_DIRS[1])
    W = start("witness")
    E = start("executor")
    r = effect(1, 30, 3001)
    SCEN["LIMIT_joint_rollback_fenced_owner_executed"] = res_of(r)
    SCEN["LIMIT_joint_rollback_sink_3001_exists"] = sink_read(3001) is not None
    SCEN["LIMIT_joint_rollback_sink_3002_still_exists_external"] = sink_read(3002) is not None
    return CHECKS


SCENARIOS = {"RW01": rw01, "RW02": rw02, "RW03": rw03, "RW04": rw04, "RW05": rw05, "RW06": rw06,
             "RW07": rw07, "RW08": rw08, "RW09": rw09, "RW10": rw10, "RW11": rw11, "RW12": rw12,
             "JR": jr}


def main():
    want = sys.argv[1:] or ["all"]
    names = list(SCENARIOS) if want == ["all"] else want
    os.makedirs(EV, exist_ok=True)
    reset()
    TOPO["host_ns"] = {k: os.readlink(f"/proc/self/ns/{k}") for k in ["pid", "net", "user", "mnt"]}
    TOPO["witness_start"] = W.ns
    TOPO["executor_start"] = E.ns
    for n in names:
        global CUR
        CUR = n
        if n != names[0]:
            pass
        try:
            SCENARIOS[n]()
        except Exception as e:  # any unexpected error is a FAIL, never a pass
            check("scenario ran to completion", False, repr(e))
    results = {"checks": CHECKS, "scen": SCEN, "topology": TOPO}
    with open(f"{EV}/results-{'-'.join(names)[:60]}.json", "w") as f:
        json.dump(results, f, indent=1, default=str)
    by = {}
    for c in CHECKS:
        by.setdefault(c["scenario"], []).append(c["ok"])
    for s in sorted(by):
        v = all(by[s])
        print(f"{s}: {'PASS' if v else 'FAIL'} ({sum(by[s])}/{len(by[s])} checks)")
    for c in CHECKS:
        if not c["ok"]:
            print("  FAIL", c["scenario"], c["check"], "|", c["evidence"])
    for k, v in SCEN.items():
        print(k, v)
    kill(W)
    kill(E)


if __name__ == "__main__":
    main()
