"""Teeth for the durable consumed-witness ledger and the injected clock.

Every test here is **behavioural**: it counts the calls the fake sink
recorded, or reads the ledger's own records.  A test that only inspected
a return value would pass against an implementation that produced the
right answer and did the wrong thing.

The two gaps this file closes:

* (a) **durable consumption.**  The in-memory ``WitnessLedger`` forgets
  its consumed set when the process exits, so a witness consumed before
  a restart is *alive* after it.  ``DurableWitnessLedger`` is
  file-backed, so the consumption survives the restart and the replay
  after it is refused.  A torn last record is handled **by name** — the
  repair names the witness the fragment claimed — and is never silently
  forgiven.
* (b) **witness expiry against an injected clock.**  An expired witness
  is refused at commit, a clock that moves backwards is refused **by
  name** (``clock moved backwards``), and the validity window is bound
  into the witness at qualification.

The sink-raises semantics stay explicit: an effect-then-raise leaves the
witness consumed, is reported as such, and is never retried.
"""
from __future__ import annotations

import json
import os
import shutil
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
        self.workdir = tempfile.mkdtemp(prefix="witness-durable-")
        self.addCleanup(shutil.rmtree, self.workdir, True)

    def path(self, name: str = "ledger.jsonl") -> str:
        return os.path.join(self.workdir, name)


# -- (a) the durable consumed-witness ledger ---------------------------------


class DurableConsumptionTests(TempDirCase):
    """Consumption survives a process restart; the replay after it is refused."""

    def test_a_consumption_survives_a_restart(self):
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        first = fixture.sink.commit(witness, action, now=11)
        self.assertTrue(first.executed)
        self.assertEqual(len(fixture.calls), 1)

        # The restart: a fresh ledger over the same file.
        fixture.reopen()
        self.assertTrue(fixture.ledger.is_consumed(witness.witness_id))
        self.assertEqual(fixture.ledger.consumed(), frozenset({witness.witness_id}))

    def test_a_replay_after_a_restart_is_refused(self):
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.sink.commit(witness, action, now=11)
        self.assertEqual(len(fixture.calls), 1)

        fixture.reopen()
        replay = fixture.sink.commit(witness, action, now=12)
        self.assertFalse(replay.executed)
        self.assertEqual(replay.reason, pw.REASON_ALREADY_CONSUMED)
        # The sink was called once in total: the restart did not re-offer it.
        self.assertEqual(len(fixture.calls), 1)

    def test_the_in_memory_ledger_loses_the_consumption_and_the_durable_one_does_not(self):
        # The counterfactual that makes the durable ledger mean something:
        # the SAME sequence against the in-memory ledger lets the replay
        # through, because the process restarted and forgot.
        action = Fixture().action()
        memory = Fixture()
        witness = memory.qualify(action)
        memory.sink.commit(witness, action, now=11)
        self.assertEqual(len(memory.calls), 1)

        # A "restart" of the in-memory ledger: a new ledger, same witness.
        restarted = Fixture()
        restarted.ledger._witnesses = memory.ledger._witnesses
        restarted.ledger._consumed = set()
        replay = restarted.sink.commit(witness, action, now=12)
        self.assertTrue(replay.executed)
        self.assertEqual(len(restarted.calls), 1)

        # The durable ledger refuses the same replay.
        durable = DurableFixture(self.path())
        durable_action = durable.action()
        durable_witness = durable.qualify(durable_action)
        durable.sink.commit(durable_witness, durable_action, now=11)
        durable.reopen()
        refused = durable.sink.commit(durable_witness, durable_action, now=12)
        self.assertFalse(refused.executed)
        self.assertEqual(refused.reason, pw.REASON_ALREADY_CONSUMED)

    def test_the_witness_body_survives_the_restart_so_the_refusal_names_the_cause(self):
        # The right refusal, for the right reason.  A ledger that kept only
        # the consumed *ids* would refuse the replay as "no such witness",
        # which is a different (and weaker) statement.
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.sink.commit(witness, action, now=11)

        fixture.reopen()
        known = fixture.ledger.get(witness.witness_id)
        self.assertIsNotNone(known)
        self.assertEqual(known.action_digest, witness.action_digest)
        self.assertEqual(known.grant_id, witness.grant_id)
        self.assertEqual(known.expires_at, witness.expires_at)
        self.assertEqual(known.valid_from, witness.valid_from)
        self.assertEqual(known.valid_until, witness.valid_until)

    def test_an_issued_but_unconsumed_witness_is_still_alive_after_a_restart(self):
        # The durable ledger must not refuse more than it should: a witness
        # that was issued and never consumed is still usable after the
        # restart.
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)

        fixture.reopen()
        self.assertFalse(fixture.ledger.is_consumed(witness.witness_id))
        outcome = fixture.sink.commit(witness, action, now=12)
        self.assertTrue(outcome.executed)
        self.assertEqual(len(fixture.calls), 1)

    def test_the_issuance_number_survives_the_restart(self):
        # A witness id carries the issuance number, so a restart that
        # reissues a number would mint a second witness with the same
        # number and a different id -- and the id would no longer be a
        # function of the issuance.
        fixture = DurableFixture(self.path())
        first = fixture.qualify(fixture.action(params={"path": "a"}))
        fixture.reopen()
        second = fixture.qualify(fixture.action(params={"path": "b"}))
        self.assertNotEqual(first.witness_id, second.witness_id)
        numbers = [
            record.number
            for record in fixture.ledger.records()
            if record.kind == pw.RECORD_ISSUE
        ]
        self.assertEqual(numbers, sorted(set(numbers)))
        self.assertEqual(len(numbers), len(set(numbers)))

    def test_the_consumption_is_on_disk_before_the_call_returns(self):
        # The consumption is written *before* the commit returns, so a
        # process that dies right after cannot lose it.
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.sink.commit(witness, action, now=11)
        with open(self.path(), encoding="utf-8") as handle:
            text = handle.read()
        records = [json.loads(line) for line in text.splitlines() if line.strip()]
        kinds = [record["kind"] for record in records]
        self.assertIn(pw.RECORD_CONSUME, kinds)
        self.assertEqual(kinds[-1], pw.RECORD_CONSUME)

    def test_a_sink_that_raises_leaves_the_witness_consumed_and_never_retried(self):
        # The sink-raises semantics, stated for the durable ledger: the
        # effect-then-raise is reported as a failure, the witness stays
        # consumed, and it is never retried -- not in this process and not
        # after a restart.
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)

        def exploding(_action):
            fixture.calls.append("attempted")
            raise RuntimeError("provider down")

        sink = pw.TrustedSink(
            exploding,
            authority=fixture.authority,
            registry=fixture.registry,
            ledger=fixture.ledger,
        )
        outcome = sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, "effect failed")
        self.assertEqual(fixture.calls, ["attempted"])

        second = sink.commit(witness, action, now=12)
        self.assertFalse(second.executed)
        self.assertEqual(second.reason, pw.REASON_ALREADY_CONSUMED)
        self.assertEqual(fixture.calls, ["attempted"])

        fixture.reopen()
        after_restart = fixture.sink.commit(witness, action, now=13)
        self.assertFalse(after_restart.executed)
        self.assertEqual(after_restart.reason, pw.REASON_ALREADY_CONSUMED)
        self.assertEqual(fixture.calls, ["attempted"])


class DurableLedgerChainTests(TempDirCase):
    """The log is append-only and hash-chained."""

    def _two_issued(self):
        """A ledger with two issue records.

        Two *issues* rather than an issue and a consume: the consume
        record is the hole this slice closes, and a chain test that
        depended on it would fail for the wrong reason against a naive
        variant.  The chain machinery is what these tests are about.
        """
        fixture = DurableFixture(self.path())
        fixture.ledger.issue(
            pw.Witness(
                witness_id="w1", grant_id="g1", action_digest="a1",
                projection_digest="p1", closure_digest="c1",
                effect_ceiling=("file.read",), purpose="read the skill",
                valid_from=0, valid_until=1000, grant_epoch=1, policy_epoch=1,
                policy_digest="sha256:p", issued_at=10, expires_at=70,
            ),
            now=10,
            number=1,
        )
        fixture.ledger.issue(
            pw.Witness(
                witness_id="w2", grant_id="g1", action_digest="a2",
                projection_digest="p2", closure_digest="c2",
                effect_ceiling=("file.read",), purpose="read the skill",
                valid_from=0, valid_until=1000, grant_epoch=1, policy_epoch=1,
                policy_digest="sha256:p", issued_at=11, expires_at=71,
            ),
            now=11,
            number=2,
        )
        return fixture

    def test_the_records_are_chained_and_the_sequence_is_gapless(self):
        fixture = self._two_issued()
        records = fixture.ledger.records()
        self.assertEqual([r.seq for r in records], [1, 2])
        self.assertEqual(records[0].prev_hash, pw.DURABLE_LEDGER_GENESIS)
        self.assertEqual(records[1].prev_hash, records[0].record_hash)

    def test_an_edited_record_breaks_the_chain_and_the_ledger_refuses_to_load(self):
        self._two_issued()
        # Edit the first record's instant, keeping the line valid JSON.
        with open(self.path(), encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        first = json.loads(lines[0])
        first["instant"] = 999
        lines[0] = json.dumps(first, sort_keys=True, separators=(",", ":"))
        with open(self.path(), "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")

        with self.assertRaises(pw.DurableLedgerError):
            pw.DurableWitnessLedger(self.path())

    def test_a_truncated_log_that_breaks_the_sequence_is_refused(self):
        self._two_issued()
        with open(self.path(), encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        # Drop the FIRST record: the second is now out of sequence.
        with open(self.path(), "w", encoding="utf-8") as handle:
            handle.write(lines[1] + "\n")
        with self.assertRaises(pw.DurableLedgerError):
            pw.DurableWitnessLedger(self.path())

    def test_a_damaged_record_in_the_middle_is_refused_not_skipped(self):
        self._two_issued()
        with open(self.path(), encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        lines[0] = "{not json at all"
        with open(self.path(), "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        with self.assertRaises(pw.DurableLedgerError):
            pw.DurableWitnessLedger(self.path())


class TornTailTests(TempDirCase):
    """A torn last record is handled by name, not silently forgiven."""

    def _torn_tail(self, ledger_path, fragment):
        """Append a half-written line to the log."""
        with open(ledger_path, "a", encoding="utf-8") as handle:
            handle.write(fragment)

    def test_a_torn_tail_is_repaired_and_the_repair_names_the_witness(self):
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        # A consume record that was cut off after the witness id.
        self._torn_tail(
            self.path(),
            '{"schema":"northstar.witness-ledger.v1","witness_id":"'
            + witness.witness_id
            + '","seq":2,"kind":"cons',
        )

        ledger = pw.DurableWitnessLedger(self.path())
        # The repair names the witness whose consumption was lost.
        self.assertEqual(ledger.repaired(), (witness.witness_id,))
        repairs = [
            record
            for record in ledger.records()
            if record.kind == pw.RECORD_REPAIR
        ]
        self.assertEqual(len(repairs), 1)
        self.assertEqual(repairs[0].witness_id, witness.witness_id)

    def test_a_torn_tail_is_never_silently_forgiven(self):
        # The counterfactual: a ledger that dropped the fragment silently
        # would leave the consumer with no idea that a consumption might
        # have been lost.  The repair record is the difference.
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        self._torn_tail(
            self.path(),
            '{"schema":"northstar.witness-ledger.v1","witness_id":"'
            + witness.witness_id
            + '","seq":2,"kind":"cons',
        )

        ledger = pw.DurableWitnessLedger(self.path())
        # The fragment is NOT a consume record: the consumption was lost.
        self.assertFalse(ledger.is_consumed(witness.witness_id))
        # But the loss is named.
        self.assertIn(witness.witness_id, ledger.repaired())

    def test_a_torn_tail_that_names_no_witness_is_still_named(self):
        fixture = DurableFixture(self.path())
        fixture.qualify(fixture.action())
        self._torn_tail(self.path(), '{"schema":"northstar.witness-led')

        ledger = pw.DurableWitnessLedger(self.path())
        # The repair exists even though the fragment named nothing, so the
        # loss is never silent.
        self.assertEqual(len(ledger.repaired()), 1)
        self.assertEqual(ledger.repaired()[0], "")
        repairs = [
            record
            for record in ledger.records()
            if record.kind == pw.RECORD_REPAIR
        ]
        self.assertEqual(len(repairs), 1)

    def test_the_repair_is_itself_in_the_chain(self):
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        self._torn_tail(
            self.path(),
            '{"schema":"northstar.witness-ledger.v1","witness_id":"'
            + witness.witness_id
            + '","seq":2,"kind":"cons',
        )

        ledger = pw.DurableWitnessLedger(self.path())
        records = ledger.records()
        # The repair chains to the last intact record.
        self.assertEqual(len(records), 2)
        self.assertEqual(records[1].prev_hash, records[0].record_hash)
        self.assertEqual(records[1].kind, pw.RECORD_REPAIR)

    def test_the_ledger_still_works_after_a_repair(self):
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        self._torn_tail(
            self.path(),
            '{"schema":"northstar.witness-ledger.v1","witness_id":"'
            + witness.witness_id
            + '","seq":2,"kind":"cons',
        )

        ledger = pw.DurableWitnessLedger(self.path())
        # The ledger is writable after the repair: a fresh witness can
        # still be issued and consumed.
        fresh = pw.Witness(
            witness_id="fresh", grant_id="g1", action_digest="a",
            projection_digest="p", closure_digest="c", effect_ceiling=("file.read",),
            purpose="read the skill", valid_from=0, valid_until=1000, grant_epoch=1,
            policy_epoch=1, policy_digest="sha256:p", issued_at=20, expires_at=80,
        )
        ledger.issue(fresh, now=20)
        self.assertTrue(ledger.consume(fresh.witness_id, now=21))
        self.assertTrue(ledger.is_consumed(fresh.witness_id))

    def test_a_torn_tail_does_not_lose_the_records_before_it(self):
        fixture = DurableFixture(self.path())
        action = fixture.action()
        witness = fixture.qualify(action)
        self._torn_tail(self.path(), '{"schema":"northstar.witness-led')

        ledger = pw.DurableWitnessLedger(self.path())
        issued = [
            record
            for record in ledger.records()
            if record.kind == pw.RECORD_ISSUE
        ]
        self.assertEqual(len(issued), 1)
        self.assertEqual(issued[0].witness_id, witness.witness_id)
        self.assertIsNotNone(ledger.get(witness.witness_id))


# -- (b) the injected clock --------------------------------------------------


class InjectedClockTests(unittest.TestCase):
    """A clock that moves backwards is refused by name."""

    def test_a_clock_that_moves_backwards_raises_by_name(self):
        clock = pw.WitnessClock(10)
        clock.read()
        with self.assertRaises(pw.ClockMovedBackwards):
            clock.observe(5)

    def test_a_clock_never_reports_an_instant_older_than_its_highest(self):
        clock = pw.WitnessClock(10)
        clock.observe(20)
        self.assertEqual(clock.highest, 20)
        with self.assertRaises(pw.ClockMovedBackwards):
            clock.observe(19)
        self.assertEqual(clock.highest, 20)

    def test_an_instant_equal_to_the_highest_is_accepted(self):
        clock = pw.WitnessClock(10)
        clock.observe(20)
        self.assertEqual(clock.observe(20), 20)

    def test_a_clock_cannot_be_advanced_backwards(self):
        clock = pw.WitnessClock(10)
        with self.assertRaises(pw.ProposalWitnessError):
            clock.advance(-1)

    def test_a_qualification_with_a_backwards_clock_is_refused_by_name(self):
        clock = pw.WitnessClock(10)
        fixture = Fixture(clock=clock)
        action = fixture.action()
        witness = fixture.qualify(action, now=10)
        self.assertIsInstance(witness, pw.Witness)
        # The clock moves; the next qualification is older.
        clock.set(100)
        outcome = fixture.qualify(action, now=50)
        self.assertIsInstance(outcome, pw.Refusal)
        self.assertEqual(outcome.reason, pw.REASON_CLOCK_BACKWARDS)

    def test_a_commit_with_a_backwards_clock_is_refused_by_name(self):
        clock = pw.WitnessClock(10)
        fixture = Fixture(clock=clock)
        action = fixture.action()
        witness = fixture.qualify(action, now=10)
        clock.set(100)
        outcome = fixture.sink.commit(witness, action, now=50)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_CLOCK_BACKWARDS)
        # The refusal happened BEFORE the consumption: a backwards clock
        # is a fault in the measurement, not an attempt.
        self.assertFalse(fixture.ledger.is_consumed(witness.witness_id))
        self.assertEqual(fixture.calls, [])

    def test_the_backwards_refusal_is_its_own_reason_not_a_state_change(self):
        # A refusal that says "the state changed" cannot be acted on: the
        # repair for a backwards clock is a different one.
        clock = pw.WitnessClock(10)
        fixture = Fixture(clock=clock)
        action = fixture.action()
        witness = fixture.qualify(action, now=10)
        clock.set(100)
        outcome = fixture.sink.commit(witness, action, now=50)
        self.assertNotEqual(outcome.reason, pw.REASON_STATE_CHANGED)
        self.assertNotEqual(outcome.reason, pw.REASON_NOT_YET_VALID)
        self.assertNotEqual(outcome.reason, pw.REASON_EXPIRED_GRANT)
        self.assertEqual(outcome.reason, pw.REASON_CLOCK_BACKWARDS)

    def test_the_clock_may_be_the_only_source_of_the_instant(self):
        clock = pw.WitnessClock(10)
        fixture = Fixture(clock=clock)
        action = fixture.action()
        witness = fixture.qualify(action, now=None)
        self.assertIsInstance(witness, pw.Witness)
        self.assertEqual(witness.issued_at, 10)
        clock.advance(1)
        outcome = fixture.sink.commit(witness, action, now=None)
        self.assertTrue(outcome.executed)
        self.assertEqual(len(fixture.calls), 1)

    def test_a_clock_that_moves_backwards_is_not_the_same_as_a_not_yet_valid_commit(self):
        # The counterfactual: with no clock, a commit at an earlier instant
        # is refused as "grant is not yet valid" -- a *policy* reason that
        # a caller can act on by qualifying again.  The backwards clock is
        # a different fault and gets a different name.
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action, now=10)
        outcome = fixture.sink.commit(witness, action, now=-1)
        self.assertEqual(outcome.reason, pw.REASON_NOT_YET_VALID)

        clock = pw.WitnessClock(10)
        clocked = Fixture(clock=clock)
        clocked_action = clocked.action()
        clocked_witness = clocked.qualify(clocked_action, now=10)
        clock.set(100)
        backwards = clocked.sink.commit(clocked_witness, clocked_action, now=-1)
        self.assertEqual(backwards.reason, pw.REASON_CLOCK_BACKWARDS)


class ExpiryTests(unittest.TestCase):
    """An expired witness is refused at commit; the window is bound in."""

    def test_an_expired_witness_is_refused_at_commit(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action, now=10, ttl_seconds=60)
        outcome = fixture.sink.commit(witness, action, now=71)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_WITNESS_EXPIRED)
        self.assertEqual(fixture.calls, [])

    def test_a_witness_inside_its_window_is_committed(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action, now=10, ttl_seconds=60)
        outcome = fixture.sink.commit(witness, action, now=70)
        self.assertTrue(outcome.executed)
        self.assertEqual(len(fixture.calls), 1)

    def test_the_validity_window_is_bound_into_the_witness_at_qualification(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action, now=10)
        self.assertEqual(witness.valid_from, 0)
        self.assertEqual(witness.valid_until, 1000)
        self.assertEqual(witness.issued_at, 10)
        self.assertEqual(witness.expires_at, 70)

    def test_the_bound_window_is_the_window_the_grant_had_when_it_was_issued(self):
        # The witness carries the window it was issued under, so a commit
        # is checked against a window that was written down -- not against
        # one recomputed from the grant at commit time.
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action, now=10)
        self.assertEqual(witness.valid_from, fixture.authority.grant("g1").valid_from)
        self.assertEqual(witness.valid_until, fixture.authority.grant("g1").valid_until)

    def test_the_expiry_is_checked_against_the_clock_when_one_is_injected(self):
        clock = pw.WitnessClock(10)
        fixture = Fixture(clock=clock)
        action = fixture.action()
        witness = fixture.qualify(action, now=10, ttl_seconds=60)
        clock.set(100)
        outcome = fixture.sink.commit(witness, action, now=100)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_WITNESS_EXPIRED)
        self.assertEqual(fixture.calls, [])

    def test_a_clock_does_not_make_an_expired_witness_committable(self):
        # The counterfactual: a naive clock implementation that only
        # checked monotonicity would let the commit through, because the
        # instant it is given (100) is not backwards.
        clock = pw.WitnessClock(10)
        fixture = Fixture(clock=clock)
        action = fixture.action()
        witness = fixture.qualify(action, now=10, ttl_seconds=60)
        clock.set(100)
        outcome = fixture.sink.commit(witness, action, now=100)
        self.assertEqual(outcome.reason, pw.REASON_WITNESS_EXPIRED)
        self.assertNotEqual(outcome.reason, pw.REASON_CLOCK_BACKWARDS)


class RefusalVocabularyTests(unittest.TestCase):
    """The vocabulary stays closed, and the new reasons are in it."""

    def test_the_new_reasons_are_in_the_closed_vocabulary(self):
        self.assertIn(pw.REASON_CLOCK_BACKWARDS, pw.REFUSAL_REASONS)
        self.assertIn(pw.REASON_TORN_TAIL, pw.REFUSAL_REASONS)

    def test_the_vocabulary_is_still_closed(self):
        self.assertEqual(len(pw.REFUSAL_REASONS), len(set(pw.REFUSAL_REASONS)))

    def test_a_non_int_now_without_a_clock_is_still_malformed(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        outcome = fixture.sink.commit(witness, action, now="now")
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_MALFORMED)


if __name__ == "__main__":
    unittest.main()
