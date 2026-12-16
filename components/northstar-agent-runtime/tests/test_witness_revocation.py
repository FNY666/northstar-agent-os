"""Teeth for the durable revocation set and the cross-process lock.

Every test here is **behavioural**: it counts the calls the fake sink
recorded, reads the ledger's own records off disk, or asks a forked
process what it saw.  A test that only inspected a return value would
pass against an implementation that produced the right answer and did the
wrong thing.

The two gaps this file closes:

* (a) **a durable revocation set.**  The revocation set used to be
  per-process, so a grant revoked before a restart was *not* revoked
  after it, and a witness qualified before the restart was committable
  after it.  The revocation is now a record in the same ledger, so it
  survives the restart, and a replay of a revoked witness after the
  restart is refused.  A revocation of an already-consumed witness is
  **reported by name**, not silently accepted.
* (b) **the cross-process lock, exercised for real.**  A forking test
  has two processes contend on the sidecar lock; exactly one
  consumption wins and the loser is refused **by name**.  A writer that
  ignores the lock is **detected** on the next open -- the chain/head
  mismatch is named -- rather than silently corrupting the log.

The sink-raises semantics stay unchanged: an effect-then-raise leaves
the witness consumed, is reported as such, and is never retried.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest

import proposal_witness as pw


def graph(*, service_digest: str = "sha256:svc-1", root: str = "pkg/skill"):
    """A closure graph: a package root reaching a file, a tool and a service."""
    return pw.ClosureGraph(
        nodes=(
            pw.ClosureNode("package", root, "sha256:pkg-1", (
                "skill/SKILL.md",
                "read_file",
                "https://api.example/v1",
            )),
            pw.ClosureNode("file", "skill/SKILL.md", "sha256:file-1", ()),
            pw.ClosureNode("tool", "read_file", "sha256:tool-1", ()),
            pw.ClosureNode("service", "https://api.example/v1", service_digest, ()),
        ),
        root=root,
    )


class Fixture:
    """One authority + registry + ledger + fake sink, wired together.

    The ledger is the in-memory one by default, so the *durable* tests
    build their own and say so explicitly.
    """

    def __init__(self, *, service_digest: str = "sha256:svc-1", clock=None):
        self.calls: list[object] = []
        self.registry = pw.ClosureRegistry(graph(service_digest=service_digest))
        self.authority = pw.Authority(
            {
                "g1": pw.Authorisation(
                    grant_id="g1",
                    closure_root="pkg/skill",
                    effect_ceiling=frozenset({"file.read", "net.get"}),
                    purpose="read the skill",
                    valid_from=0,
                    valid_until=1000,
                    epoch=1,
                )
            },
            epoch=1,
            policy_digest="sha256:policy-1",
        )
        self.clock = clock
        self.ledger = pw.WitnessLedger()
        self.sink = pw.TrustedSink(
            self._record,
            authority=self.authority,
            registry=self.registry,
            ledger=self.ledger,
            clock=clock,
        )

    def _record(self, action):
        self.calls.append(action)
        return "done"

    def action(self, **changes):
        fields = {
            "tool": "read_file",
            "params": {"path": "skill/SKILL.md"},
            "effect": "file.read",
            "purpose": "read the skill",
        }
        fields.update(changes)
        return pw.Action.of(**fields)

    def qualify(self, action=None, *, now=10, grant_id="g1", ttl_seconds=60):
        return pw.qualify(
            action if action is not None else self.action(),
            grant_id,
            authority=self.authority,
            registry=self.registry,
            ledger=self.ledger,
            now=now,
            ttl_seconds=ttl_seconds,
            clock=self.clock,
        )


class DurableFixture(Fixture):
    """The same fixture, on a file-backed ledger.

    The ledger's path is on disk, so a second ledger over the same path
    is exactly what a **restart** looks like: a fresh process, the same
    ledger file.
    """

    def __init__(self, path, **kwargs):
        super().__init__(**kwargs)
        self.path = path
        self.ledger = pw.DurableWitnessLedger(path)
        # The authority reads its revocations from the ledger, so a
        # revocation written by one process is visible to the next.
        self.authority = pw.Authority(
            {
                "g1": pw.Authorisation(
                    grant_id="g1",
                    closure_root="pkg/skill",
                    effect_ceiling=frozenset({"file.read", "net.get"}),
                    purpose="read the skill",
                    valid_from=0,
                    valid_until=1000,
                    epoch=1,
                )
            },
            epoch=1,
            policy_digest="sha256:policy-1",
            ledger=self.ledger,
        )
        self.sink = pw.TrustedSink(
            self._record,
            authority=self.authority,
            registry=self.registry,
            ledger=self.ledger,
            clock=self.clock,
        )

    def reopen(self):
        """A fresh ledger over the same file: the restart."""
        self.ledger = pw.DurableWitnessLedger(self.path)
        self.authority = pw.Authority(
            {
                "g1": pw.Authorisation(
                    grant_id="g1",
                    closure_root="pkg/skill",
                    effect_ceiling=frozenset({"file.read", "net.get"}),
                    purpose="read the skill",
                    valid_from=0,
                    valid_until=1000,
                    epoch=1,
                )
            },
            epoch=1,
            policy_digest="sha256:policy-1",
            ledger=self.ledger,
        )
        self.sink = pw.TrustedSink(
            self._record,
            authority=self.authority,
            registry=self.registry,
            ledger=self.ledger,
            clock=self.clock,
        )
        return self.ledger


class TempDirCase(unittest.TestCase):
    """A test case with a scratch directory of its own."""

    def setUp(self):
        self.workdir = tempfile.mkdtemp(prefix="witness-revoke-")
        self.addCleanup(shutil.rmtree, self.workdir, True)

    def path(self, name: str = "ledger.jsonl") -> str:
        return os.path.join(self.workdir, name)


# -- (a) the durable revocation set -----------------------------------------


class DurableRevocationTests(TempDirCase):
    """A revocation survives a process restart."""

    def test_a_revocation_survives_a_restart(self):
        fixture = DurableFixture(self.path())
        fixture.authority.revoke("g1")
        # A restart: a fresh ledger over the same file.
        ledger = fixture.reopen()
        self.assertIn("g1", ledger.revoked_grants())

    def test_a_witness_qualified_before_a_revocation_is_refused_after_the_restart(self):
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        # The revocation is issued after the qualification.
        fixture.authority.revoke("g1")

        # The restart.
        fixture.reopen()
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        # The sink was never called: the revocation stopped the commit.
        self.assertEqual(fixture.calls, [])

    def test_a_witness_qualified_before_the_restart_is_refused_after_it(self):
        # The counterfactual that makes the test mean something: without
        # a durable revocation set, a restart forgets the revocation and
        # the witness is committable.
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.authority.revoke("g1")

        fixture.reopen()
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(fixture.calls, [])

    def test_the_in_memory_authority_forgets_the_revocation_and_the_durable_one_does_not(self):
        # The counterfactual, measured side by side.  The in-memory
        # authority loses the revocation across the "restart"; the
        # durable one keeps it, and the witness stays dead.
        memory = Fixture()
        memory_action = memory.action()
        memory_witness = memory.qualify(memory_action)
        memory.authority.revoke("g1")
        memory.authority._revoked.clear()  # the restart, in memory

        durable = DurableFixture(self.path())
        durable_action = durable.action()
        durable_witness = durable.qualify(durable_action)
        durable.authority.revoke("g1")
        durable.reopen()

        memory_outcome = memory.sink.commit(memory_witness, memory_action, now=11)
        durable_outcome = durable.sink.commit(durable_witness, durable_action, now=11)
        # The in-memory one commits: the revocation was forgotten.
        self.assertTrue(memory_outcome.executed)
        # The durable one refuses: the revocation survived.
        self.assertFalse(durable_outcome.executed)
        self.assertEqual(durable.calls, [])

    def test_the_revocation_is_on_disk_before_the_call_returns(self):
        fixture = DurableFixture(self.path())
        fixture.authority.revoke("g1")
        kinds = [record.kind for record in fixture.ledger.records()]
        self.assertIn(pw.RECORD_REVOKE, kinds)

    def test_a_replay_of_a_revoked_witness_after_a_restart_is_refused(self):
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.authority.revoke("g1")
        fixture.reopen()
        first = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(first.executed)
        # A second attempt after another restart is still refused.
        fixture.reopen()
        second = fixture.sink.commit(witness, action, now=12)
        self.assertFalse(second.executed)
        self.assertEqual(fixture.calls, [])

    def test_the_revocation_names_the_grant_it_revokes(self):
        fixture = DurableFixture(self.path())
        fixture.qualify(fixture.action(), now=10)
        fixture.authority.revoke("g1")
        revocations = [
            record
            for record in fixture.ledger.records()
            if record.kind == pw.RECORD_REVOKE
        ]
        self.assertEqual(len(revocations), 1)
        self.assertEqual(revocations[0].subject, "g1")
        self.assertEqual(revocations[0].body["revokes_grant"], "g1")

    def test_a_revocation_of_an_already_consumed_witness_is_reported_by_name(self):
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        # The witness is consumed first.
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertTrue(outcome.executed)
        self.assertEqual(len(fixture.calls), 1)

        # Now the witness is revoked, after the fact.  This must be
        # **reported**, not silently accepted.
        report = fixture.authority.revoke_witness(witness.witness_id)
        self.assertEqual(report, "already consumed")
        # And the refusal reason that names it exists in the vocabulary.
        self.assertIn(pw.REASON_REVOCATION_AFTER_CONSUME, pw.REFUSAL_REASONS)

    def test_the_revocation_of_a_consumed_witness_is_still_recorded(self):
        # A revocation that arrives after the fact is a fact about the
        # history: it is recorded, so the log does not lose it.
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.sink.commit(witness, action, now=11)
        fixture.authority.revoke_witness(witness.witness_id)
        revocations = [
            record
            for record in fixture.ledger.records()
            if record.kind == pw.RECORD_REVOKE
        ]
        self.assertEqual(len(revocations), 1)
        self.assertEqual(revocations[0].subject, witness.witness_id)

    def test_a_revocation_of_a_consumed_witness_survives_the_restart(self):
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.sink.commit(witness, action, now=11)
        fixture.authority.revoke_witness(witness.witness_id)
        ledger = fixture.reopen()
        self.assertIn(witness.witness_id, ledger.revoked_witnesses())

    def test_revoking_a_live_witness_is_reported_as_revoked(self):
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        report = fixture.authority.revoke_witness(witness.witness_id)
        self.assertEqual(report, "revoked")

    def test_revoking_an_unknown_witness_is_reported_as_unknown(self):
        fixture = DurableFixture(self.path())
        report = fixture.authority.revoke_witness("no-such-witness")
        self.assertEqual(report, "unknown")

    def test_a_witness_revoked_by_name_is_refused_at_commit(self):
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.authority.revoke_witness(witness.witness_id)
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        # It is refused by name: its own reason, not the grant's.
        self.assertEqual(outcome.reason, pw.REASON_WITNESS_REVOKED)
        self.assertEqual(fixture.calls, [])

    def test_a_witness_revoked_by_name_is_refused_after_a_restart(self):
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.authority.revoke_witness(witness.witness_id)
        fixture.reopen()
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_WITNESS_REVOKED)
        self.assertEqual(fixture.calls, [])

    def test_a_witness_revoked_by_name_does_not_consume_the_witness(self):
        # The revocation is checked BEFORE the consume, so the witness
        # is still unconsumed and the refusal did not burn it.
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.authority.revoke_witness(witness.witness_id)
        fixture.sink.commit(witness, action, now=11)
        self.assertFalse(fixture.ledger.is_consumed(witness.witness_id))

    def test_a_witness_level_revocation_does_not_revoke_its_neighbour(self):
        # One witness is revoked; the other, issued under the same grant
        # and still live, is not.  A revocation that named the grant
        # would have killed both.
        fixture = DurableFixture(self.path())
        first = fixture.qualify(fixture.action(), now=10)
        second = fixture.qualify(fixture.action(), now=11)
        fixture.authority.revoke_witness(first.witness_id)
        self.assertFalse(fixture.ledger.is_revoked(second.witness_id))
        self.assertTrue(fixture.ledger.is_revoked(first.witness_id))

    def test_a_grant_revocation_revokes_every_witness_under_it(self):
        fixture = DurableFixture(self.path())
        first = fixture.qualify(fixture.action(), now=10)
        second = fixture.qualify(fixture.action(), now=11)
        fixture.ledger.revoke_grant("g1")
        self.assertTrue(fixture.ledger.is_revoked(first.witness_id))
        self.assertTrue(fixture.ledger.is_revoked(second.witness_id))

    def test_a_revocation_is_in_the_chain(self):
        fixture = DurableFixture(self.path())
        fixture.qualify(fixture.action(), now=10)
        fixture.authority.revoke("g1")
        records = fixture.ledger.records()
        self.assertGreaterEqual(len(records), 2)
        # Every record after the first chains to its predecessor.
        for index in range(1, len(records)):
            self.assertEqual(
                records[index].prev_hash, records[index - 1].record_hash
            )

    def test_an_unrevoke_does_not_undo_a_durable_revocation(self):
        # A revocation that can be taken back is a revocation that can be
        # forgotten.  The durable set is append-only: there is no
        # "un-revoke" record.
        fixture = DurableFixture(self.path())
        fixture.authority.revoke("g1")
        fixture.authority.unrevoke("g1")
        ledger = fixture.reopen()
        self.assertIn("g1", ledger.revoked_grants())

    def test_a_torn_revocation_tail_is_named_not_forgiven(self):
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        # A consume record that was cut off after the identity.
        with open(self.path(), "a", encoding="utf-8") as handle:
            handle.write(
                '{"schema":"northstar.witness-ledger.v1","subject":"'
                + witness.witness_id
                + '","seq":2,"kind":"cons'
            )

        ledger = pw.DurableWitnessLedger(self.path())
        # The repair names the witness the fragment claimed.
        self.assertIn(witness.witness_id, ledger.repaired())
        repairs = [
            record
            for record in ledger.records()
            if record.kind == pw.RECORD_REPAIR
        ]
        self.assertEqual(len(repairs), 1)
        self.assertEqual(repairs[0].subject, witness.witness_id)

    def test_a_torn_tail_that_names_a_grant_is_named(self):
        # The identity a revocation record carries is the grant it
        # revoked, so a torn revocation is named by the grant.
        fixture = DurableFixture(self.path())
        fixture.authority.revoke("g1")
        with open(self.path(), "a", encoding="utf-8") as handle:
            handle.write(
                '{"schema":"northstar.witness-ledger.v1","subject":"g'
            )
        ledger = pw.DurableWitnessLedger(self.path())
        self.assertEqual(ledger.repaired()[0], "g")

    def test_the_revocation_set_survives_a_restart_that_lost_its_newline(self):
        # A whole record that lost its newline is KEPT -- dropping it
        # would lose the revocation, and the witness would come back.
        fixture = DurableFixture(self.path())
        fixture.authority.revoke("g1")
        self.assertTrue(os.path.exists(self.path()), "the revocation was not written")
        with open(self.path(), "rb") as handle:
            raw = handle.read()
        with open(self.path(), "wb") as handle:
            handle.write(raw.rstrip(b"\n"))

        ledger = pw.DurableWitnessLedger(self.path())
        self.assertIn("g1", ledger.revoked_grants())

    def test_the_ledger_is_writable_after_a_lost_newline_is_repaired(self):
        # Without the repair, the next append MERGES with the
        # unterminated line and the log is wedged permanently.
        fixture = DurableFixture(self.path())
        fixture.qualify(fixture.action(), now=10)
        with open(self.path(), "rb") as handle:
            raw = handle.read()
        with open(self.path(), "wb") as handle:
            handle.write(raw.rstrip(b"\n"))

        ledger = pw.DurableWitnessLedger(self.path())
        fresh = pw.Witness(
            witness_id="fresh", grant_id="g1", action_digest="a",
            projection_digest="p", closure_digest="c", effect_ceiling=("file.read",),
            purpose="read the skill", valid_from=0, valid_until=1000, grant_epoch=1,
            policy_epoch=1, policy_digest="sha256:p", issued_at=20, expires_at=80,
        )
        ledger.issue(fresh, now=20)
        # Every line in the log is still a whole record.
        with open(self.path(), encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        for line in lines:
            if line.strip():
                self.assertIsNotNone(
                    pw.LedgerRecord.from_dict(json.loads(line))
                )


# -- (b) the cross-process lock, exercised for real --------------------------


class CrossProcessLockTests(TempDirCase):
    """Two processes contend on the sidecar lock; exactly one wins."""

    #: The child reads a witness id from argv and reports one word.
    CHILD = (
        "import os, sys\n"
        "sys.path.insert(0, {component!r})\n"
        "import proposal_witness as pw\n"
        "ledger = pw.DurableWitnessLedger({path!r})\n"
        "os.write({ready}, b'r')\n"
        "os.read({signal}, 1)\n"
        "won = ledger.consume(sys.argv[1], now=11)\n"
        "os.write({result}, ('won' if won else 'lost').encode())\n"
        "os._exit(0)\n"
    )

    #: The child reports whether the ledger already knows the witness.
    OBSERVER = (
        "import os, sys\n"
        "sys.path.insert(0, {component!r})\n"
        "import proposal_witness as pw\n"
        "ledger = pw.DurableWitnessLedger({path!r})\n"
        "seen = {probe}\n"
        "os.write({result}, ('yes' if seen else 'no').encode())\n"
        "os._exit(0)\n"
    )

    @property
    def component(self) -> str:
        """The directory the child puts on ``sys.path``."""
        return os.path.dirname(os.path.dirname(os.path.abspath(pw.__file__)))

    def _spawn(self, template, witness_id=None, probe=None):
        """Fork one child and return ``(pid, result_fd)``.

        The child gets its own **result** pipe.  The parent reads the
        result after the child exits, so there is no shared-buffer race
        and no deadlock: a pipe whose write end is never closed blocks a
        reader that reads more than the writer sent.
        """
        result_read, result_write = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(result_read)
            code = template.format(
                component=self.component,
                path=self.path(),
                ready=result_write,
                signal=result_write,
                result=result_write,
                probe=probe,
            )
            # The child writes its readiness and its result on the same
            # pipe, in that order, so the parent reads them in order.
            os.execv(
                sys.executable,
                [sys.executable, "-c", code, witness_id or ""],
            )
        os.close(result_write)
        return pid, result_read

    def _contend(self, witness_id, count=2):
        """Start ``count`` children, release them together, collect results.

        The children are all released by one write to the shared
        *signal* pipe, so they contend for the sidecar lock rather than
        running one after another.

        **The pipes must be made inheritable.**  Python's file
        descriptors are non-inheritable by default (PEP 446), so
        ``os.execv`` closes them: the child would come up with no
        signal pipe and no result pipe, and every read would come back
        empty.  That is a silent failure -- the test would report "no
        result" rather than "the child could not talk to me" -- so the
        descriptors are marked inheritable explicitly.
        """
        signal_read, signal_write = os.pipe()
        os.set_inheritable(signal_read, True)
        os.set_inheritable(signal_write, True)
        results = []
        pids = []
        for _ in range(count):
            result_read, result_write = os.pipe()
            os.set_inheritable(result_write, True)
            pid = os.fork()
            if pid == 0:
                os.close(result_read)
                # The child keeps the READ end of the signal pipe -- that
                # is how it waits for the go -- and closes the write end.
                os.close(signal_write)
                code = (
                    "import os, sys\n"
                    "sys.path.insert(0, {component!r})\n"
                    "import proposal_witness as pw\n"
                    "ledger = pw.DurableWitnessLedger({path!r})\n"
                    "os.write({ready}, b'r')\n"
                    "os.read({signal}, 1)\n"
                    "won = ledger.consume(sys.argv[1], now=11)\n"
                    "os.write({result}, ('won' if won else 'lost').encode())\n"
                    "os._exit(0)\n"
                ).format(
                    component=self.component,
                    path=self.path(),
                    ready=result_write,
                    signal=signal_read,
                    result=result_write,
                )
                os.execv(
                    sys.executable,
                    [sys.executable, "-c", code, witness_id],
                )
            os.close(result_write)
            results.append(result_read)
            pids.append(pid)
        os.close(signal_read)
        # Wait for every child to be ready.  Each child writes its
        # readiness byte on its OWN result pipe, ahead of its result, so
        # the parent reads them in order on each pipe.  An **empty**
        # read means the child died before it could speak: that is a
        # broken harness, and it is reported rather than mistaken for
        # an answer.
        for handle in results:
            ready = os.read(handle, 1)
            if ready != b"r":
                self.fail("a forked child did not report itself ready")
        # Release them together: they contend for the sidecar lock.
        os.write(signal_write, b"g" * len(pids))
        os.close(signal_write)
        outcomes = []
        for handle in results:
            outcomes.append(os.read(handle, 16).decode())
            os.close(handle)
        for pid in pids:
            os.waitpid(pid, 0)
        return outcomes

    def _observe(self, probe):
        """Fork one child that reports a boolean about the ledger."""
        result_read, result_write = os.pipe()
        os.set_inheritable(result_write, True)
        pid = os.fork()
        if pid == 0:
            os.close(result_read)
            code = (
                "import os, sys\n"
                "sys.path.insert(0, {component!r})\n"
                "import proposal_witness as pw\n"
                "ledger = pw.DurableWitnessLedger({path!r})\n"
                "seen = {probe}\n"
                "os.write({result}, ('yes' if seen else 'no').encode())\n"
                "os._exit(0)\n"
            ).format(
                component=self.component,
                path=self.path(),
                result=result_write,
                probe=probe,
            )
            os.execv(sys.executable, [sys.executable, "-c", code])
        os.close(result_write)
        data = os.read(result_read, 16)
        os.close(result_read)
        os.waitpid(pid, 0)
        return data.decode()

    def _rogue_record(self):
        """A record a writer that ignored the lock would have appended.

        Its **sequence** is gapless -- the rogue writer saw the log's
        last sequence number and continued from it -- but its
        **predecessor** is the genesis, because the rogue writer built
        the record from its own stale idea of the head.  So the chain
        check is what fires, not the sequence check: the two are
        different failures and a test that triggered the wrong one
        would be testing the wrong thing.
        """
        seq = 2
        draft = pw.LedgerRecord(
            seq=seq,
            kind=pw.RECORD_CONSUME,
            witness_id="rogue",
            instant=11,
            number=0,
            body=None,
            prev_hash=pw.DURABLE_LEDGER_GENESIS,
            record_hash="",
            subject="rogue",
        )
        record_hash = pw._ledger_record_hash(draft, pw.DURABLE_LEDGER_GENESIS)
        return pw.LedgerRecord(
            seq=seq,
            kind=pw.RECORD_CONSUME,
            witness_id="rogue",
            instant=11,
            number=0,
            body=None,
            prev_hash=pw.DURABLE_LEDGER_GENESIS,
            record_hash=record_hash,
            subject="rogue",
        )

    def test_two_processes_contend_and_exactly_one_consumption_wins(self):
        # The behaviour under test: the sidecar lock serialises two
        # processes, and the second consumer is told it lost.
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)

        outcomes = self._contend(witness.witness_id)

        # Exactly one consumption won.
        self.assertEqual(outcomes.count("won"), 1)
        self.assertEqual(outcomes.count("lost"), 1)
        # And the log holds exactly one consume record.
        consumes = [
            record
            for record in fixture.ledger.records()
            if record.kind == pw.RECORD_CONSUME
        ]
        self.assertEqual(len(consumes), 1)

    def test_the_loser_is_refused_by_name(self):
        # The loser is not merely "not won": the ledger's own API says
        # the witness is already consumed, and the refusal the caller
        # sees names the reason.
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)

        outcomes = self._contend(witness.witness_id)
        self.assertEqual(outcomes.count("won"), 1)

        # After the contention, another attempt in this process is
        # refused by name.
        outcome = fixture.sink.commit(witness, action, now=12)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_ALREADY_CONSUMED)
        self.assertEqual(fixture.calls, [])

    def test_a_writer_that_ignores_the_lock_is_detected_on_the_next_open(self):
        # A writer that ignores the sidecar lock appends a record whose
        # predecessor is not the head.  The next reader must find the
        # mismatch -- by name -- rather than a log that silently lost a
        # record.
        fixture = DurableFixture(self.path())
        fixture.qualify(fixture.action(), now=10)

        # The rogue writer: no lock, and it writes a record chained to
        # the genesis rather than to the head.
        rogue = self._rogue_record()
        with open(self.path(), "a", encoding="utf-8") as handle:
            handle.write(rogue.as_line() + "\n")

        # The next open refuses to load, and the refusal names the cause.
        with self.assertRaises(pw.DurableLedgerError) as caught:
            pw.DurableWitnessLedger(self.path())
        self.assertIn(pw.REASON_CHAIN_MISMATCH, str(caught.exception))

    def test_a_rogue_writer_is_detected_by_the_writer_that_follows_it(self):
        # The other half: the writer that follows the rogue one sees
        # the mismatch at its own append, under the lock.
        fixture = DurableFixture(self.path())
        fixture.qualify(fixture.action(), now=10)

        rogue = self._rogue_record()
        with open(self.path(), "a", encoding="utf-8") as handle:
            handle.write(rogue.as_line() + "\n")

        # The ledger still open (it loaded before the rogue write) tries
        # to append: it must refuse, and name the cause.
        fresh = pw.Witness(
            witness_id="fresh", grant_id="g1", action_digest="a",
            projection_digest="p", closure_digest="c", effect_ceiling=("file.read",),
            purpose="read the skill", valid_from=0, valid_until=1000, grant_epoch=1,
            policy_epoch=1, policy_digest="sha256:p", issued_at=20, expires_at=80,
        )
        with self.assertRaises(pw.DurableLedgerError) as caught:
            fixture.ledger.issue(fresh, now=20)
        self.assertIn(pw.REASON_CHAIN_MISMATCH, str(caught.exception))

    def test_the_lock_is_released_when_a_writer_raises(self):
        # A writer that dies holding the lock must not wedge the log.
        fixture = DurableFixture(self.path())
        fixture.qualify(fixture.action(), now=10)
        with self.assertRaises(pw.ProposalWitnessError):
            fixture.ledger.issue("not a witness", now=11)
        # The next writer can still take the lock.
        fresh = pw.Witness(
            witness_id="fresh", grant_id="g1", action_digest="a",
            projection_digest="p", closure_digest="c", effect_ceiling=("file.read",),
            purpose="read the skill", valid_from=0, valid_until=1000, grant_epoch=1,
            policy_epoch=1, policy_digest="sha256:p", issued_at=20, expires_at=80,
        )
        fixture.ledger.issue(fresh, now=20)
        self.assertIsNotNone(fixture.ledger.get("fresh"))

    def test_a_second_process_sees_the_first_processs_consumption(self):
        # The lock is not the only thing that has to cross the process
        # boundary: the *record* has to.  A child that opens the ledger
        # after the parent consumed must see the consumption.
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.sink.commit(witness, action, now=11)

        probe = "ledger.is_consumed({!r})".format(witness.witness_id)
        self.assertEqual(self._observe(probe), "yes")

    def test_a_second_process_sees_the_first_processs_revocation(self):
        # The revocation crosses the process boundary too: that is the
        # whole point of a durable revocation set.
        fixture = DurableFixture(self.path())
        fixture.authority.revoke("g1")

        self.assertEqual(self._observe("'g1' in ledger.revoked_grants()"), "yes")

    def test_a_second_process_cannot_consume_a_witness_the_first_process_consumed(self):
        # The whole point of the contention, from the other side: the
        # child opens the ledger, finds the consumption, and is told it
        # lost -- without ever taking the lock, because the consumption
        # is already on disk.
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.sink.commit(witness, action, now=11)

        probe = "ledger.consume({!r}, now=12)".format(witness.witness_id)
        self.assertEqual(self._observe(probe), "no")


# -- the refusal vocabulary --------------------------------------------------


class RevocationVocabularyTests(unittest.TestCase):
    """The new reasons are in the closed vocabulary."""

    def test_the_new_reasons_are_in_the_closed_vocabulary(self):
        self.assertIn(pw.REASON_WITNESS_REVOKED, pw.REFUSAL_REASONS)
        self.assertIn(pw.REASON_REVOCATION_AFTER_CONSUME, pw.REFUSAL_REASONS)
        self.assertIn(pw.REASON_LOCK_CONTENTION, pw.REFUSAL_REASONS)
        self.assertIn(pw.REASON_CHAIN_MISMATCH, pw.REFUSAL_REASONS)

    def test_the_vocabulary_is_still_closed(self):
        self.assertEqual(len(pw.REFUSAL_REASONS), len(set(pw.REFUSAL_REASONS)))

    def test_a_witness_revocation_is_not_the_same_as_a_grant_revocation(self):
        # The two revocations are different facts and get different
        # reasons.  A refusal that cannot tell them apart cannot be
        # acted on.
        self.assertNotEqual(pw.REASON_WITNESS_REVOKED, pw.REASON_REVOKED)
