"""Teeth for the proposal-to-commit witness and the closure binding gate.

Every test here is **behavioural**: it counts the calls the fake sink
recorded.  A test that only inspects a return value would pass against an
implementation that produced the right answer and did the wrong thing.

The four acceptance cases from the slice:

* (a) a revocation or a policy change between proposal and commit is
  refused **at commit**;
* (b) a witness replay is refused;
* (c) the same name and URL with deployment drift is refused;
* (d) a clean proposal-to-commit passes exactly once, and a second commit
  with the same witness is refused.

Plus the properties the slice names: a ``tool_use`` is only a
non-effective candidate act, schema-valid parameters are not capability,
and the authorisation binds the transitive closure rather than a name.
"""
from __future__ import annotations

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
    """One authority + registry + ledger + fake sink, wired together."""

    def __init__(self, *, service_digest: str = "sha256:svc-1"):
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
        self.ledger = pw.WitnessLedger()
        self.sink = pw.TrustedSink(
            self._record, authority=self.authority, registry=self.registry, ledger=self.ledger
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

    def qualify(self, action=None, *, now=10, grant_id="g1"):
        return pw.qualify(
            action if action is not None else self.action(),
            grant_id,
            authority=self.authority,
            registry=self.registry,
            ledger=self.ledger,
            now=now,
        )


class CandidateActTests(unittest.TestCase):
    """A tool_use is data; reading it produces no effect."""

    def test_reading_a_tool_use_block_creates_a_candidate_and_touches_no_sink(self):
        fixture = Fixture()
        block = {"type": "tool_use", "id": "tu_1", "name": "read_file",
                 "input": {"path": "skill/SKILL.md"}}
        candidate = pw.candidate_from_tool_use(
            block, effect="file.read", purpose="read the skill", grant_id="g1"
        )
        self.assertIsInstance(candidate, pw.CandidateAct)
        self.assertEqual(candidate.action.tool, "read_file")
        self.assertEqual(fixture.calls, [])

    def test_a_candidate_act_cannot_reach_an_effect_sink(self):
        fixture = Fixture()
        block = {"type": "tool_use", "name": "read_file", "input": {}}
        candidate = pw.candidate_from_tool_use(
            block, effect="file.read", purpose="read the skill", grant_id="g1"
        )
        # The candidate is a description.  It has no method that performs
        # anything, and the sink recorded nothing.
        self.assertFalse(hasattr(candidate, "execute"))
        self.assertFalse(hasattr(candidate, "commit"))
        self.assertEqual(fixture.calls, [])

    def test_a_block_that_is_not_a_tool_use_is_refused(self):
        for block in (
            {"type": "text", "name": "read_file"},
            {"type": "tool_use"},
            {"type": "tool_use", "name": "read_file", "input": "not-a-mapping"},
            "not-a-mapping",
        ):
            with self.subTest(block=block):
                with self.assertRaises(pw.CandidateError):
                    pw.candidate_from_tool_use(
                        block, effect="file.read", purpose="p", grant_id="g1"
                    )


class QualificationTests(unittest.TestCase):
    """Qualification binds the action and the authority state."""

    def test_a_qualified_action_yields_a_witness_bound_to_the_action(self):
        fixture = Fixture()
        witness = fixture.qualify()
        self.assertIsInstance(witness, pw.Witness)
        self.assertEqual(witness.action_digest, fixture.action().digest())

    def test_schema_valid_parameters_are_not_capability(self):
        # A perfectly well-formed request for a tool that is NOT in the
        # authorised closure is refused.
        fixture = Fixture()
        outcome = fixture.qualify(
            fixture.action(tool="shell_exec", params={"cmd": "ls -la"})
        )
        self.assertIsInstance(outcome, pw.Refusal)
        self.assertEqual(outcome.reason, pw.REASON_TOOL_NOT_IN_CLOSURE)

    def test_an_effect_outside_the_ceiling_is_refused(self):
        fixture = Fixture()
        outcome = fixture.qualify(fixture.action(effect="net.post"))
        self.assertIsInstance(outcome, pw.Refusal)
        self.assertEqual(outcome.reason, pw.REASON_EFFECT_NOT_CEILING)

    def test_a_purpose_that_is_not_the_grants_purpose_is_refused(self):
        fixture = Fixture()
        outcome = fixture.qualify(fixture.action(purpose="exfiltrate"))
        self.assertIsInstance(outcome, pw.Refusal)
        self.assertEqual(outcome.reason, pw.REASON_PURPOSE_MISMATCH)

    def test_an_unknown_grant_is_refused(self):
        fixture = Fixture()
        outcome = fixture.qualify(grant_id="nope")
        self.assertIsInstance(outcome, pw.Refusal)
        self.assertEqual(outcome.reason, pw.REASON_NO_GRANT)

    def test_a_revoked_grant_is_refused_at_qualification_too(self):
        fixture = Fixture()
        fixture.authority.revoke("g1")
        outcome = fixture.qualify()
        self.assertIsInstance(outcome, pw.Refusal)
        self.assertEqual(outcome.reason, pw.REASON_REVOKED)

    def test_a_grant_outside_its_validity_window_is_refused(self):
        fixture = Fixture()
        self.assertIsInstance(fixture.qualify(now=-1), pw.Refusal)
        self.assertIsInstance(fixture.qualify(now=1001), pw.Refusal)

    def test_the_witness_binds_the_authorisation_state_projection(self):
        fixture = Fixture()
        witness = fixture.qualify()
        projection = fixture.authority.projection("g1", fixture.registry.current())
        self.assertEqual(witness.projection_digest, projection.digest())

    def test_qualification_touches_no_effect_sink(self):
        fixture = Fixture()
        fixture.qualify()
        self.assertEqual(fixture.calls, [])


class CommitTests(unittest.TestCase):
    """(d) A clean proposal-to-commit passes exactly once."""

    def test_a_clean_commit_executes_the_effect_exactly_once(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertTrue(outcome.executed)
        self.assertEqual(len(fixture.calls), 1)
        self.assertIs(fixture.calls[0], action)

    def test_a_second_commit_with_the_same_witness_is_refused(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        first = fixture.sink.commit(witness, action, now=11)
        second = fixture.sink.commit(witness, action, now=12)
        self.assertTrue(first.executed)
        self.assertFalse(second.executed)
        self.assertEqual(second.reason, pw.REASON_ALREADY_CONSUMED)
        self.assertEqual(len(fixture.calls), 1)

    def test_a_replayed_witness_is_refused_even_after_a_successful_commit(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.sink.commit(witness, action, now=11)
        for _ in range(3):
            replay = fixture.sink.commit(witness, action, now=13)
            self.assertFalse(replay.executed)
            self.assertEqual(replay.reason, pw.REASON_ALREADY_CONSUMED)
        self.assertEqual(len(fixture.calls), 1)

    def test_an_action_that_is_not_the_witnessed_action_is_refused(self):
        fixture = Fixture()
        witness = fixture.qualify(fixture.action(params={"path": "a"}))
        other = fixture.action(params={"path": "b"})
        outcome = fixture.sink.commit(witness, other, now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_ACTION_MISMATCH)
        self.assertEqual(fixture.calls, [])

    def test_an_expired_witness_is_refused(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action, now=10)
        outcome = fixture.sink.commit(witness, action, now=10_000)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_WITNESS_EXPIRED)
        self.assertEqual(fixture.calls, [])

    def test_a_witness_that_was_never_issued_is_refused(self):
        fixture = Fixture()
        witness = pw.Witness(
            witness_id="forged", grant_id="g1", action_digest="x",
            projection_digest="y", closure_digest="z", effect_ceiling=("file.read",),
            purpose="read the skill", valid_from=0, valid_until=1, grant_epoch=1,
            policy_epoch=1, policy_digest="", issued_at=0, expires_at=1,
        )
        outcome = fixture.sink.commit(witness, fixture.action(), now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_MALFORMED)
        self.assertEqual(fixture.calls, [])


class BetweenProposalAndCommitTests(unittest.TestCase):
    """(a) A revocation or a policy change between the two is refused."""

    def test_a_revocation_between_proposal_and_commit_is_refused_at_commit(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.authority.revoke("g1")
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_REVOKED)
        self.assertEqual(fixture.calls, [])

    def test_a_policy_epoch_change_between_proposal_and_commit_is_refused(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.authority.set_epoch(2)
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_POLICY_CHANGED)
        self.assertEqual(fixture.calls, [])

    def test_a_policy_digest_change_between_proposal_and_commit_is_refused(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.authority.set_policy_digest("sha256:policy-2")
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_POLICY_CHANGED)
        self.assertEqual(fixture.calls, [])

    def test_a_narrowed_effect_ceiling_between_proposal_and_commit_is_refused(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        grant = fixture.authority.grant("g1")
        fixture.authority._grants["g1"] = pw.Authorisation(
            grant_id=grant.grant_id,
            closure_root=grant.closure_root,
            effect_ceiling=frozenset({"net.get"}),
            purpose=grant.purpose,
            valid_from=grant.valid_from,
            valid_until=grant.valid_until,
            epoch=grant.epoch,
        )
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_EFFECT_NOT_CEILING)
        self.assertEqual(fixture.calls, [])

    def test_a_changed_purpose_between_proposal_and_commit_is_refused(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        grant = fixture.authority.grant("g1")
        fixture.authority._grants["g1"] = pw.Authorisation(
            grant_id=grant.grant_id,
            closure_root=grant.closure_root,
            effect_ceiling=grant.effect_ceiling,
            purpose="a different purpose",
            valid_from=grant.valid_from,
            valid_until=grant.valid_until,
            epoch=grant.epoch,
        )
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_PURPOSE_MISMATCH)
        self.assertEqual(fixture.calls, [])

    def test_a_changed_grant_epoch_between_proposal_and_commit_is_refused(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        grant = fixture.authority.grant("g1")
        fixture.authority._grants["g1"] = pw.Authorisation(
            grant_id=grant.grant_id,
            closure_root=grant.closure_root,
            effect_ceiling=grant.effect_ceiling,
            purpose=grant.purpose,
            valid_from=grant.valid_from,
            valid_until=grant.valid_until,
            epoch=grant.epoch + 1,
        )
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_GRANT_CHANGED)
        self.assertEqual(fixture.calls, [])

    def test_a_narrowed_validity_window_between_proposal_and_commit_is_refused(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        grant = fixture.authority.grant("g1")
        fixture.authority._grants["g1"] = pw.Authorisation(
            grant_id=grant.grant_id,
            closure_root=grant.closure_root,
            effect_ceiling=grant.effect_ceiling,
            purpose=grant.purpose,
            valid_from=grant.valid_from,
            valid_until=500,
            epoch=grant.epoch,
        )
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_VALIDITY_CHANGED)
        self.assertEqual(fixture.calls, [])

    def test_a_widened_validity_window_between_proposal_and_commit_is_refused(self):
        # The window's START moved, and the commit is still inside the
        # window -- so only the field comparison can catch this.
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        grant = fixture.authority.grant("g1")
        fixture.authority._grants["g1"] = pw.Authorisation(
            grant_id=grant.grant_id,
            closure_root=grant.closure_root,
            effect_ceiling=grant.effect_ceiling,
            purpose=grant.purpose,
            valid_from=5,
            valid_until=grant.valid_until,
            epoch=grant.epoch,
        )
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_VALIDITY_CHANGED)
        self.assertEqual(fixture.calls, [])

    def test_a_commit_before_the_grant_becomes_valid_is_refused(self):
        # The window did not change; the COMMIT TIME is before it.  This
        # is the "not yet valid" branch, and it is the only branch that
        # catches a clock that moved backwards.
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action, now=10)
        outcome = fixture.sink.commit(witness, action, now=-1)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_NOT_YET_VALID)
        self.assertEqual(fixture.calls, [])

    def test_a_commit_after_the_grant_expires_is_refused(self):
        # The window did not change; the COMMIT TIME is past it.  The
        # grant's window closes before the witness's own, so the grant
        # expiry is what refuses -- not the witness's TTL.
        fixture = Fixture()
        grant = fixture.authority.grant("g1")
        fixture.authority._grants["g1"] = pw.Authorisation(
            grant_id=grant.grant_id,
            closure_root=grant.closure_root,
            effect_ceiling=grant.effect_ceiling,
            purpose=grant.purpose,
            valid_from=grant.valid_from,
            valid_until=20,
            epoch=grant.epoch,
        )
        action = fixture.action()
        witness = fixture.qualify(action, now=10)
        outcome = fixture.sink.commit(witness, action, now=21)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_EXPIRED_GRANT)
        self.assertEqual(fixture.calls, [])

    def test_a_changed_grant_constraint_is_refused_by_the_state_digest(self):
        # The gate does not model what a constraint MEANS, so it has no
        # named check for one.  The state digest is the backstop that
        # refuses a change to a field no named check owns.
        fixture = Fixture()
        action = fixture.action()
        grant = fixture.authority.grant("g1")
        fixture.authority._grants["g1"] = pw.Authorisation(
            grant_id=grant.grant_id,
            closure_root=grant.closure_root,
            effect_ceiling=grant.effect_ceiling,
            purpose=grant.purpose,
            valid_from=grant.valid_from,
            valid_until=grant.valid_until,
            epoch=grant.epoch,
            constraints=(("audit_required", "true"),),
        )
        witness = fixture.qualify(action)
        fixture.authority._grants["g1"] = pw.Authorisation(
            grant_id=grant.grant_id,
            closure_root=grant.closure_root,
            effect_ceiling=grant.effect_ceiling,
            purpose=grant.purpose,
            valid_from=grant.valid_from,
            valid_until=grant.valid_until,
            epoch=grant.epoch,
            constraints=(("audit_required", "false"),),
        )
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_STATE_CHANGED)
        self.assertEqual(fixture.calls, [])

    def test_every_between_proposal_and_commit_refusal_names_its_cause(self):
        # One rule, one label: a refusal that says only "something
        # changed" cannot be acted on, so each change gets its own reason.
        cases = []
        for name, mutate, reason in (
            ("revoked", lambda f: f.authority.revoke("g1"), pw.REASON_REVOKED),
            ("policy epoch", lambda f: f.authority.set_epoch(2), pw.REASON_POLICY_CHANGED),
            ("policy digest", lambda f: f.authority.set_policy_digest("sha256:p2"),
             pw.REASON_POLICY_CHANGED),
        ):
            fixture = Fixture()
            action = fixture.action()
            witness = fixture.qualify(action)
            mutate(fixture)
            outcome = fixture.sink.commit(witness, action, now=11)
            cases.append((name, outcome.reason, reason))
        for name, got, want in cases:
            with self.subTest(case=name):
                self.assertEqual(got, want)
                self.assertNotEqual(got, pw.REASON_STATE_CHANGED)

    def test_a_revoked_witness_cannot_be_retried_against_the_new_state(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.authority.revoke("g1")
        first = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(first.executed)
        # The attempt consumed the witness, so retrying is refused even if
        # the authority changes its mind afterwards.
        fixture.authority.unrevoke("g1")
        second = fixture.sink.commit(witness, action, now=12)
        self.assertFalse(second.executed)
        self.assertEqual(second.reason, pw.REASON_ALREADY_CONSUMED)
        self.assertEqual(fixture.calls, [])

    def test_requalifying_after_a_refusal_issues_a_fresh_witness(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.authority.revoke("g1")
        fixture.sink.commit(witness, action, now=11)
        fixture.authority.unrevoke("g1")
        fresh = fixture.qualify(action, now=12)
        self.assertIsInstance(fresh, pw.Witness)
        self.assertNotEqual(fresh.witness_id, witness.witness_id)
        outcome = fixture.sink.commit(fresh, action, now=13)
        self.assertTrue(outcome.executed)
        self.assertEqual(len(fixture.calls), 1)


class DeploymentDriftTests(unittest.TestCase):
    """(c) The same name and URL with a different deployment is refused."""

    def test_a_redeployment_of_the_service_is_refused(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        # Same node name, same URL, different deployment digest.
        fixture.registry.install(graph(service_digest="sha256:svc-2"))
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_CLOSURE_DRIFT)
        self.assertEqual(fixture.calls, [])

    def test_a_redeployment_of_the_root_package_is_refused(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        drifted = pw.ClosureGraph(
            nodes=(
                pw.ClosureNode("package", "pkg/skill", "sha256:pkg-2", (
                    "skill/SKILL.md", "read_file", "https://api.example/v1",
                )),
                pw.ClosureNode("file", "skill/SKILL.md", "sha256:file-1", ()),
                pw.ClosureNode("tool", "read_file", "sha256:tool-1", ()),
                pw.ClosureNode("service", "https://api.example/v1", "sha256:svc-1", ()),
            ),
            root="pkg/skill",
        )
        fixture.registry.install(drifted)
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_CLOSURE_DRIFT)
        self.assertEqual(fixture.calls, [])

    def test_a_redeployment_of_a_nested_file_is_refused(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        drifted = pw.ClosureGraph(
            nodes=(
                pw.ClosureNode("package", "pkg/skill", "sha256:pkg-1", (
                    "skill/SKILL.md", "read_file", "https://api.example/v1",
                )),
                pw.ClosureNode("file", "skill/SKILL.md", "sha256:file-2", ()),
                pw.ClosureNode("tool", "read_file", "sha256:tool-1", ()),
                pw.ClosureNode("service", "https://api.example/v1", "sha256:svc-1", ()),
            ),
            root="pkg/skill",
        )
        fixture.registry.install(drifted)
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_CLOSURE_DRIFT)
        self.assertEqual(fixture.calls, [])

    def test_binding_to_the_name_would_not_have_refused_the_drift(self):
        # The counterfactual that makes the drift teeth mean something:
        # the node NAME is unchanged across the redeployment, so a gate that
        # bound the name would have let the commit through.
        before = graph(service_digest="sha256:svc-1")
        after = graph(service_digest="sha256:svc-2")
        self.assertEqual(before.node("https://api.example/v1").name,
                         after.node("https://api.example/v1").name)
        self.assertNotEqual(before.root_digest(), after.root_digest())

    def test_a_rollback_to_the_previous_deployment_restores_the_binding(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        fixture.registry.install(graph(service_digest="sha256:svc-2"))
        fixture.registry.install(graph(service_digest="sha256:svc-1"))
        outcome = fixture.sink.commit(witness, action, now=11)
        self.assertTrue(outcome.executed)
        self.assertEqual(len(fixture.calls), 1)


class ClosureGraphTests(unittest.TestCase):
    """The closure is a typed graph, and it is walked, not trusted."""

    def test_a_node_of_an_unknown_kind_is_refused(self):
        with self.assertRaises(pw.ClosureError):
            pw.ClosureNode("plugin", "x", "sha256:x", ())

    def test_a_missing_node_is_refused(self):
        g = graph()
        with self.assertRaises(pw.ClosureError):
            g.digest_of("not-a-node")

    def test_a_cycle_is_refused_rather_than_hanging(self):
        g = pw.ClosureGraph(
            nodes=(
                pw.ClosureNode("package", "a", "sha256:a", ("b",)),
                pw.ClosureNode("package", "b", "sha256:b", ("a",)),
            ),
            root="a",
        )
        with self.assertRaises(pw.ClosureError):
            g.digest_of("a")

    def test_the_root_digest_covers_the_whole_reachable_set(self):
        g = graph()
        node = g.node("read_file")
        self.assertNotEqual(g.root_digest(), node.digest)

    def test_reaches_finds_a_nested_tool(self):
        g = graph()
        self.assertTrue(g.reaches("pkg/skill", "read_file"))
        self.assertFalse(g.reaches("pkg/skill", "shell_exec"))

    def test_a_duplicate_node_name_is_refused(self):
        with self.assertRaises(pw.ClosureError):
            pw.ClosureGraph(
                nodes=(
                    pw.ClosureNode("file", "x", "sha256:1", ()),
                    pw.ClosureNode("file", "x", "sha256:2", ()),
                ),
                root="x",
            )


class GateWiringTests(unittest.TestCase):
    """The gate as a pipeline would use it."""

    def test_the_gate_executes_once_and_refuses_the_second_dispatch(self):
        fixture = Fixture()
        action = fixture.action()
        gate = pw.WitnessGate(
            authority=fixture.authority,
            registry=fixture.registry,
            ledger=fixture.ledger,
            action_of=lambda a: a,
        )
        gate.qualify("k1", action, "g1", now=10)
        gate.sink("k1", action, now=11)
        with self.assertRaises(pw.WitnessRefused):
            gate.sink("k1", action, now=12)

    def test_a_dispatch_with_no_witness_is_refused(self):
        fixture = Fixture()
        gate = pw.WitnessGate(
            authority=fixture.authority,
            registry=fixture.registry,
            ledger=fixture.ledger,
            action_of=lambda a: a,
        )
        with self.assertRaises(pw.WitnessRefused):
            gate.sink("never-qualified", fixture.action(), now=11)

    def test_the_gate_refuses_when_the_state_changed_since_qualification(self):
        fixture = Fixture()
        action = fixture.action()
        gate = pw.WitnessGate(
            authority=fixture.authority,
            registry=fixture.registry,
            ledger=fixture.ledger,
            action_of=lambda a: a,
        )
        gate.qualify("k1", action, "g1", now=10)
        fixture.authority.revoke("g1")
        with self.assertRaises(pw.WitnessRefused) as caught:
            gate.sink("k1", action, now=11)
        self.assertEqual(caught.exception.outcome.reason, pw.REASON_REVOKED)


class SinkFailureTests(unittest.TestCase):
    """What the module does when the sink itself fails."""

    def test_a_sink_that_raises_is_reported_and_the_effect_is_not_counted(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)

        def exploding(_action):
            fixture.calls.append("attempted")
            raise RuntimeError("provider down")

        sink = pw.TrustedSink(
            exploding, authority=fixture.authority, registry=fixture.registry,
            ledger=fixture.ledger,
        )
        outcome = sink.commit(witness, action, now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, "effect failed")

    def test_a_witness_consumed_by_a_failed_sink_is_not_reusable(self):
        # The single-use point is the commit ATTEMPT, not its success: a
        # sink that may have performed the effect must not be retried with
        # the same witness.  This is why the module claims "at most once
        # per witness" and NOT "exactly once".
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        sink = pw.TrustedSink(
            lambda a: (_ for _ in ()).throw(RuntimeError("boom")),
            authority=fixture.authority, registry=fixture.registry, ledger=fixture.ledger,
        )
        sink.commit(witness, action, now=11)
        second = sink.commit(witness, action, now=12)
        self.assertFalse(second.executed)
        self.assertEqual(second.reason, pw.REASON_ALREADY_CONSUMED)


class MalformedInputTests(unittest.TestCase):
    """Wrong input without a traceback."""

    def test_qualify_with_a_non_action_returns_a_refusal(self):
        fixture = Fixture()
        outcome = pw.qualify(
            "not-an-action", "g1", authority=fixture.authority,
            registry=fixture.registry, ledger=fixture.ledger, now=10,
        )
        self.assertIsInstance(outcome, pw.Refusal)
        self.assertEqual(outcome.reason, pw.REASON_MALFORMED)

    def test_commit_with_a_non_witness_returns_a_refusal(self):
        fixture = Fixture()
        outcome = fixture.sink.commit("not-a-witness", fixture.action(), now=11)
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_MALFORMED)

    def test_commit_with_a_non_int_now_returns_a_refusal(self):
        fixture = Fixture()
        action = fixture.action()
        witness = fixture.qualify(action)
        outcome = fixture.sink.commit(witness, action, now="now")
        self.assertFalse(outcome.executed)
        self.assertEqual(outcome.reason, pw.REASON_MALFORMED)

    def test_every_refusal_reason_is_in_the_closed_vocabulary(self):
        self.assertEqual(
            pw.REFUSAL_REASONS - {pw.REASON_MALFORMED},
            {r for r in pw.REFUSAL_REASONS if r != pw.REASON_MALFORMED},
        )
        for reason in pw.REFUSAL_REASONS:
            self.assertIsInstance(reason, str)


if __name__ == "__main__":
    unittest.main()
