#!/usr/bin/env python3
"""Task 34 acceptance tests T34-01..10 plus fault matrix. Deterministic: no sleep, no retries.

Every controller step is a separate OS process (controller_cli.py), so injected crashes are real
process exits (exit code 77). Concurrency (T34-07) launches processes together; the asserted
invariant holds for every interleaving, so the verdict does not depend on timing.
Test worlds live under /var/tmp (ext4), not the FUSE workspace.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import t34  # noqa: E402

CLI = os.path.join(HERE, "controller_cli.py")
ROOT = "/var/tmp/t34x"
CRASH_RC = 77
LOG = []  # per-process invocation record for the evidence file


def cli(d, *args, resdedupe="1", nowit=False):
    cmd = [sys.executable, CLI, "--dir", d, "--resdedupe", resdedupe]
    if nowit:
        cmd.append("--nowit")
    cmd += list(args)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    rec = {"argv": [a for a in cmd[3:]], "rc": p.returncode}
    if p.stderr.strip():
        rec["stderr_tail"] = p.stderr.strip().splitlines()[-1]
    if p.returncode == CRASH_RC:
        rec["out"] = "INJECTED_CRASH"
        LOG.append(rec)
        return CRASH_RC, None
    line = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else None
    rec["out"] = json.loads(line) if line else None
    LOG.append(rec)
    return p.returncode, rec["out"]


def world(name, nowit=False, resdedupe="1"):
    os.makedirs(ROOT, exist_ok=True)
    d = tempfile.mkdtemp(prefix=name + "_", dir=ROOT)
    rc, out = cli(d, "init", nowit=nowit, resdedupe=resdedupe)
    assert rc == 0, out
    return d


def res_counts(d, eid, resdedupe="1"):
    r = t34.Resource(os.path.join(d, "resource.db"), dedupe=resdedupe == "1")
    c = r.counts(eid)
    r.c.close()
    return c


def store_status(d, nowit=False):
    _, out = cli(d, "status", nowit=nowit)
    return out


def effect_state(d, eid):
    for e in store_status(d)["store"]["effects"]:
        if e["effect_id"] == eid:
            return e["state"]
    return None


def warrant_state(d, wid):
    for w in store_status(d)["store"]["warrants"]:
        if w["warrant_id"] == wid:
            return w["state"]
    return None


class T34_01(unittest.TestCase):
    def test_same_warrant_repeated_executes_once(self):
        d = world("t01")
        self.assertEqual(cli(d, "issue", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")[0], 0)
        rc1, o1 = cli(d, "run", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
        rc2, o2 = cli(d, "run", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
        self.assertEqual(o1["status"], "DONE")
        self.assertEqual(o2, {"reject": "WARRANT_ALREADY_CONSUMED", "rollback_protection": o2["rollback_protection"]})
        self.assertEqual(res_counts(d, "E1")["applied"], 1)


class T34_02(unittest.TestCase):
    def test_two_warrants_same_effect_not_executed_twice(self):
        d = world("t02")
        cli(d, "issue", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
        cli(d, "issue", "--gen", "1", "--wid", "W2", "--eid", "E1", "--hash", "H1")
        _, o1 = cli(d, "run", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
        _, o2 = cli(d, "run", "--gen", "1", "--wid", "W2", "--eid", "E1", "--hash", "H1")
        self.assertEqual(o1["status"], "DONE")
        self.assertEqual(o2["status"], "EXISTING_DONE")
        self.assertEqual(o2["sends"], {})
        self.assertEqual(res_counts(d, "E1")["applied"], 1)
        self.assertEqual(warrant_state(d, "W2"), "CONSUMED")


class T34_03(unittest.TestCase):
    def test_crash_between_consume_and_mutation_recovers_atomically(self):
        d = world("t03a")
        cli(d, "issue", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
        rc, _ = cli(d, "run", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1", "--crash", "after_consume")
        self.assertEqual(rc, CRASH_RC)
        # Consume and INTENT were committed together, so the warrant and the effect agree.
        self.assertEqual(warrant_state(d, "W1"), "CONSUMED")
        self.assertEqual(effect_state(d, "E1"), "INTENT")
        self.assertEqual(res_counts(d, "E1")["applied"], 0)
        _, t = cli(d, "takeover")
        rc, rec = cli(d, "recover", "--gen", str(t["gen"]))
        self.assertEqual(rec["recovered"][0][0], "E1")
        self.assertEqual(rec["recovered"][0][1]["status"], "DONE")
        self.assertEqual(rec["sends"], {"E1": 1})  # INTENT -> one send with the new generation
        self.assertEqual(res_counts(d, "E1")["applied"], 1)
        self.assertEqual(effect_state(d, "E1"), "DONE")

    def test_crash_after_resource_commit_recovers_from_resource_evidence(self):
        d = world("t03b")
        cli(d, "issue", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
        rc, _ = cli(d, "run", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1", "--resfault", "crash_after_commit")
        self.assertEqual(rc, CRASH_RC)
        self.assertEqual(effect_state(d, "E1"), "SENT")
        _, t = cli(d, "takeover")
        _, rec = cli(d, "recover", "--gen", str(t["gen"]))
        self.assertEqual(rec["recovered"], [["E1", {"status": "DONE_FROM_RESOURCE"}]])
        self.assertEqual(rec["sends"], {})
        self.assertEqual(res_counts(d, "E1")["applied"], 1)


class T34_04(unittest.TestCase):
    def test_lost_ack_leaves_unknown_and_not_resent(self):
        d = world("t04")
        cli(d, "issue", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
        cli(d, "issue", "--gen", "1", "--wid", "W2", "--eid", "E1", "--hash", "H1")
        _, o = cli(d, "run", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1", "--resfault", "ack_lost")
        self.assertEqual(o["status"], "UNKNOWN")
        self.assertEqual(effect_state(d, "E1"), "UNKNOWN")
        self.assertEqual(res_counts(d, "E1")["applied"], 1)
        _, o2 = cli(d, "run", "--gen", "1", "--wid", "W2", "--eid", "E1", "--hash", "H1")
        self.assertEqual(o2["reject"], "EFFECT_UNKNOWN_RECONCILE_FIRST")
        self.assertEqual(o2.get("sends"), None)
        self.assertEqual(res_counts(d, "E1")["received"], 1)  # no resend reached the resource

    def test_request_lost_unknown_then_reconcile_aborts_without_resend(self):
        d = world("t04b")
        cli(d, "issue", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
        _, o = cli(d, "run", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1", "--resfault", "request_lost")
        self.assertEqual(o["status"], "UNKNOWN")
        self.assertEqual(res_counts(d, "E1")["applied"], 0)
        _, t = cli(d, "takeover")
        _, rec = cli(d, "recover", "--gen", str(t["gen"]))
        self.assertEqual(rec["recovered"], [["E1", {"status": "UNKNOWN_KEPT_NOT_RESENT"}]])
        self.assertEqual(rec["sends"], {})
        _, r = cli(d, "resolve", "--gen", str(t["gen"]), "--eid", "E1")
        self.assertEqual(r["status"], "ABORTED_NOT_APPLIED")
        # request_lost means the request never reached the resource: nothing recorded, nothing applied.
        self.assertEqual(res_counts(d, "E1"), {"received": 0, "stale": 0, "applied": 0})


class T34_05(unittest.TestCase):
    def test_resign_after_unknown_does_not_execute_again(self):
        d = world("t05")
        cli(d, "issue", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
        cli(d, "run", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1", "--resfault", "ack_lost")
        _, t = cli(d, "takeover")
        g = str(t["gen"])
        self.assertEqual(cli(d, "issue", "--gen", g, "--wid", "W3", "--eid", "E1", "--hash", "H1")[0], 0)
        _, o = cli(d, "run", "--gen", g, "--wid", "W3", "--eid", "E1", "--hash", "H1")
        self.assertEqual(o["reject"], "EFFECT_UNKNOWN_RECONCILE_FIRST")
        _, rec = cli(d, "recover", "--gen", g)
        self.assertEqual(rec["sends"], {})
        self.assertEqual(res_counts(d, "E1")["applied"], 1)


class T34_06(unittest.TestCase):
    def test_effect_id_bound_to_other_hash_rejected(self):
        d = world("t06")
        cli(d, "issue", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
        cli(d, "issue", "--gen", "1", "--wid", "W2", "--eid", "E1", "--hash", "H2")
        cli(d, "run", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
        _, o = cli(d, "run", "--gen", "1", "--wid", "W2", "--eid", "E1", "--hash", "H2")
        self.assertEqual(o["reject"], "EFFECT_HASH_MISMATCH")
        self.assertEqual(res_counts(d, "E1")["applied"], 1)

    def test_warrant_with_tampered_mac_rejected(self):
        d = world("t06b")
        cli(d, "issue", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
        import sqlite3
        c = sqlite3.connect(os.path.join(d, "store.db"))
        c.execute("UPDATE warrants SET effect_hash='H9' WHERE warrant_id='W1'")
        c.commit()
        c.close()
        _, o = cli(d, "run", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H9")
        self.assertEqual(o["reject"], "WARRANT_BAD_MAC")
        self.assertEqual(res_counts(d, "E1")["applied"], 0)


class T34_07(unittest.TestCase):
    N = 8

    def test_concurrent_attempts_at_most_one_success(self):
        d = world("t07")
        for i in range(self.N):
            cli(d, "issue", "--gen", "1", "--wid", f"W{i}", "--eid", "E1", "--hash", "H1")
        procs = [
            subprocess.Popen(
                [sys.executable, CLI, "--dir", d, "run", "--gen", "1", "--wid", f"W{i}", "--eid", "E1", "--hash", "H1"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            for i in range(self.N)
        ]
        outs = []
        for p in procs:
            so, se = p.communicate(timeout=120)
            self.assertEqual(p.returncode, 0, se)
            outs.append(json.loads(so.strip().splitlines()[-1]))
        successes = [o for o in outs if o.get("status") == "DONE"]
        self.assertLessEqual(len(successes), 1)
        self.assertEqual(res_counts(d, "E1")["applied"], 1)
        for o in outs:
            ok = o.get("status") in ("DONE", "EXISTING_DONE") or o.get("reject") == "EFFECT_IN_PROGRESS"
            self.assertTrue(ok, o)


class T34_08(unittest.TestCase):
    def test_revived_old_controller_rejected(self):
        d = world("t08")
        cli(d, "issue", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
        cli(d, "run", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
        cli(d, "issue", "--gen", "1", "--wid", "W2", "--eid", "E2", "--hash", "H2")
        _, t = cli(d, "takeover")
        self.assertEqual(t["gen"], 2)
        # The revived process opens generation 1 and must be refused.
        _, o = cli(d, "run", "--gen", "1", "--wid", "W2", "--eid", "E2", "--hash", "H2")
        self.assertEqual(o["reject"], "FENCED")
        self.assertEqual(res_counts(d, "E2")["applied"], 0)
        # In-process: an old controller object that was live before takeover cannot write.
        res = t34.Resource(os.path.join(d, "resource.db"))
        old = t34.Controller(os.path.join(d, "store.db"), res, None, 1)
        with self.assertRaises(t34.Reject) as cm:
            old.issue("W9", "E9", "H9")
        self.assertEqual(cm.exception.code, "FENCED")
        # The resource rejects a stale token directly.
        with self.assertRaises(t34.Reject) as cm:
            res.apply("E9", "H9", 1)
        self.assertEqual(cm.exception.code, "RESOURCE_STALE_TOKEN")
        self.assertEqual(res_counts(d, "E9")["applied"], 0)


class T34_08_late_write(unittest.TestCase):
    def test_stale_controller_cannot_finish_effect_after_takeover(self):
        d = world("t08b")
        store = os.path.join(d, "store.db")
        res = t34.Resource(os.path.join(d, "resource.db"))
        cli(d, "issue", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
        old = t34.open_controller(store, None, res, 1)
        # The old gen-1 controller has consumed W1 and marked E1 SENT, then the process stalls.
        # Takeover then moves the store to gen 2.
        old.c.execute("INSERT INTO effects(effect_id,effect_hash,state,warrant_id,gen,result) VALUES('E1','H1','SENT','W1',1,NULL)")
        old.c.execute("UPDATE warrants SET state='CONSUMED', consumed_gen=1 WHERE warrant_id='W1'")
        t34.takeover(store, None, res)
        with self.assertRaises(t34.Reject) as cm:
            old._finish("E1", "DONE", "late")
        self.assertEqual(cm.exception.code, "FENCED")
        c = t34._conn(store)
        self.assertEqual(c.execute("SELECT state FROM effects WHERE effect_id='E1'").fetchone()[0], "SENT")
        c.close()


class T34_09(unittest.TestCase):
    def test_db_rollback_without_external_evidence_no_protection_claim(self):
        d = world("t09", nowit=True)
        cli(d, "issue", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1", nowit=True)
        snap = os.path.join(d, "store.snap")
        shutil.copyfile(os.path.join(d, "store.db"), snap)
        _, o = cli(d, "run", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1", nowit=True)
        self.assertEqual(o["status"], "DONE")
        # Roll the controller's store back to before the run. No witness exists.
        shutil.copyfile(snap, os.path.join(d, "store.db"))
        rc, o2 = cli(d, "open", "--gen", "1", nowit=True)
        self.assertEqual(rc, 0)
        self.assertEqual(o2["rollback_protection"], "NOT_PROVIDED")
        self.assertEqual(warrant_state(d, "W1"), "ISSUED")  # the rollback is visible, not hidden
        # The rolled-back store can re-run W1 at the controller level. The resource's own
        # idempotency key limits the damage here. This test records that it depends on the resource.
        _, o3 = cli(d, "run", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1", nowit=True)
        # The rolled-back store re-sends at controller level. The resource's key returns the stored result.
        self.assertEqual(o3["status"], "DONE")
        self.assertEqual(o3["sends"], {"E1": 1})
        self.assertEqual(o3["result"], o["result"])
        self.assertEqual(res_counts(d, "E1")["applied"], 1)

    def test_same_rollback_without_resource_dedupe_duplicates(self):
        # Control: shows that the rollback limit is real when the resource has no idempotency.
        d = world("t09c", nowit=True, resdedupe="0")
        cli(d, "issue", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1", nowit=True, resdedupe="0")
        snap = os.path.join(d, "store.snap")
        shutil.copyfile(os.path.join(d, "store.db"), snap)
        cli(d, "run", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1", nowit=True, resdedupe="0")
        shutil.copyfile(snap, os.path.join(d, "store.db"))
        cli(d, "run", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1", nowit=True, resdedupe="0")
        self.assertEqual(res_counts(d, "E1", resdedupe="0")["applied"], 2)


class T34_10(unittest.TestCase):
    def test_witness_rollback_reproduces_task33_boundary(self):
        d = world("t10")
        cli(d, "issue", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
        wsnap = os.path.join(d, "witness.snap")
        ssnap = os.path.join(d, "store.snap")
        shutil.copyfile(os.path.join(d, "witness.db"), wsnap)
        shutil.copyfile(os.path.join(d, "store.db"), ssnap)  # consistent pair at gen 1
        cli(d, "run", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
        _, t = cli(d, "takeover")
        g = t["gen"]
        self.assertEqual(g, 2)
        # Case A: only the witness rolls back. The store is at gen 2 and the witness is at gen 1.
        shutil.copyfile(wsnap, os.path.join(d, "witness.db"))
        rc, o = cli(d, "open", "--gen", str(g))
        self.assertEqual(o["reject"], "WITNESS_BEHIND_LOCAL")
        rc, o = cli(d, "takeover")
        self.assertEqual(o["reject"], "WITNESS_BEHIND_LOCAL")
        # Case B: the witness and the store roll back together to the consistent gen-1 pair.
        # This is accepted. The resource high-water (gen 2) still blocks old tokens.
        shutil.copyfile(ssnap, os.path.join(d, "store.db"))
        rc, o = cli(d, "open", "--gen", "1")
        self.assertEqual(rc, 0)
        self.assertEqual(o["gen"], 1)
        _, t2 = cli(d, "takeover")
        self.assertGreater(t2["gen"], 2)  # max(local, witness, resource) + 1
        self.assertEqual(res_counts(d, "E1")["applied"], 1)


class FaultMatrix(unittest.TestCase):
    """Crash point x resource fault. Asserts: applied <= 1, UNKNOWN never resent, recovery idempotent."""

    CRASHES = [None, "after_consume", "after_sent"]
    RES = [None, "ack_lost", "request_lost", "crash_before_commit", "crash_after_commit"]

    def test_matrix(self):
        rows = []
        for cp in self.CRASHES:
            for rf in self.RES:
                with self.subTest(crash=cp, resfault=rf):
                    d = world(f"mx_{cp}_{rf}")
                    cli(d, "issue", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1")
                    args = ["run", "--gen", "1", "--wid", "W1", "--eid", "E1", "--hash", "H1"]
                    if cp:
                        args += ["--crash", cp]
                    if rf:
                        args += ["--resfault", rf]
                    cli(d, *args)
                    _, t = cli(d, "takeover")
                    g = str(t["gen"])
                    before = res_counts(d, "E1")["received"]
                    _, r1 = cli(d, "recover", "--gen", g)
                    state_after_1 = effect_state(d, "E1")
                    recv_after_1 = res_counts(d, "E1")
                    self.assertLessEqual(recv_after_1["applied"], 1)
                    if state_after_1 == "UNKNOWN":
                        self.assertEqual(r1["sends"], {})
                        self.assertEqual(recv_after_1["received"], before)
                    _, r2 = cli(d, "recover", "--gen", g)
                    self.assertEqual(r2["sends"], {})
                    self.assertEqual(effect_state(d, "E1"), state_after_1)
                    self.assertLessEqual(res_counts(d, "E1")["applied"], 1)
                    rows.append({"crash": cp, "resfault": rf, "effect_after_recover": state_after_1,
                                 "applied": recv_after_1["applied"], "recover": r1["recovered"]})
        MATRIX_ROWS.extend(rows)


MATRIX_ROWS = []


if __name__ == "__main__":
    res = unittest.main(exit=False, verbosity=2)
    ev = {
        "tests_run": res.result.testsRun,
        "failures": len(res.result.failures),
        "errors": len(res.result.errors),
        "skipped": len(res.result.skipped),
        "matrix": MATRIX_ROWS,
        "invocations": len(LOG),
    }
    out = os.environ.get("T34_EVIDENCE")
    if out:
        with open(out, "w") as f:
            json.dump(ev, f, indent=1, sort_keys=True)
    sys.exit(0 if res.result.wasSuccessful() else 1)
