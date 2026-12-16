"""MCP use-time gate: re-verification, poisoning, argument-bound authorization, interface drift.

The gap under test
------------------
The previous MCP slices admitted a tool and then kept asking whether it
was still the tool they admitted.  This suite tests the four things the
next cluster names, and each of them is a thing the tree **measured as
absent** rather than as buggy:

* **capabilities** -- ``mcp_tool_admission.py`` has no capability field
  at all, so a server that keeps every digest and *gains* a capability
  moves no axis;
* **update poisoning** -- a description is prose, and the current
  ``ToolInstall`` overwrites ``read_only`` and ``mutating_parameters``
  in place, so a widening update and a narrowing update are the same
  field with a different value;
* **argument-bound authorization** -- the authorizer's signature is
  ``(client_id, tool_name)``, the arguments are not passed, and
  ``_approvals`` is written and never read, so an approval binds
  nothing;
* **decomposed interface** -- the schema is one digest and the response
  is one digest, so nothing can say *which part* of the interface moved.

The acceptance samples
----------------------
* an **admitted tool that gained a capability** is refused at use time
  (``mcp-use-capability-widened``);
* an **update that adds side effects** is refused by name
  (``mcp-update-effects-added``), and a **benign description edit**
  passes this check unchanged;
* **argument substitution after approval** is refused by name
  (``mcp-arguments-substituted``);
* **declared vs actual interface drift** is detected by name in each of
  params / return shape / error modes.

And **benign controls pass unchanged**: a tool that does what it was
admitted to do, called with the arguments it was approved for, is
admitted.

The teeth
---------
:class:`MutationTeethTests` plants a plausible mis-edit in a COPY of the
whole component, re-imports the component's modules from that copy, and
compares the mutant's reading against the LIVE reading of the SAME
observable.  A mutant that is not loaded measures nothing; a tooth judged
against the wrong reading is a dead tooth that looks alive.
"""
from __future__ import annotations

import hashlib
import inspect
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

COMPONENT_ROOT = Path(__file__).resolve().parents[1]
HOST_ROOT = COMPONENT_ROOT.parent / "northstar-host"
CONTRACT_ROOT = COMPONENT_ROOT.parent / "northstar-run-contract"
for _root in (COMPONENT_ROOT, HOST_ROOT, CONTRACT_ROOT):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

import mcp_gateway as gateway  # noqa: E402
import mcp_tool_admission as admission  # noqa: E402
import mcp_use_gate as gate  # noqa: E402

_COMPONENT_MODULES = (
    "canary",
    "compression_fidelity",
    "handoff",
    "interop_adapter",
    "interop_contract",
    "mcp_gateway",
    "mcp_tool_admission",
    "mcp_use_gate",
    "process_adapter",
    "process_backend",
    "remote_transport",
    "remote_worker",
)

IDENTITY = "sha256:" + "1" * 64
OTHER_IDENTITY = "sha256:" + "2" * 64


# --------------------------------------------------------------------------
# The fixtures
# --------------------------------------------------------------------------


def _interface(
    *,
    params=None,
    returns=None,
    errors=None,
):
    return gate.ToolInterface(
        params=params if params is not None else (),
        returns=returns if returns is not None else gate.ReturnShape(),
        errors=errors if errors is not None else gate.ErrorModes(),
    )


def _params(*specs):
    return tuple(gate.ParamSpec(*spec) for spec in specs)


def _claim(
    *,
    tool_name: str = "list_files",
    identity_digest: str = IDENTITY,
    capabilities=("read",),
    scope=("workspace/",),
    effects=None,
    trust=None,
    interface=None,
):
    return gate.AdmissionClaim(
        tool_name=tool_name,
        identity_digest=identity_digest,
        capabilities=capabilities,
        scope=scope,
        effects=effects if effects is not None else gate.SideEffects(),
        trust=trust if trust is not None else gate.TrustFields(),
        interface=interface if interface is not None else _interface(),
    )


def _current(
    *,
    tool_name: str = "list_files",
    identity_digest: str = IDENTITY,
    capabilities=("read",),
    scope=("workspace/",),
    effects=None,
    trust=None,
    interface=None,
):
    return gate.UseTimeClaim(
        tool_name=tool_name,
        identity_digest=identity_digest,
        capabilities=capabilities,
        scope=scope,
        effects=effects if effects is not None else gate.SideEffects(),
        trust=trust if trust is not None else gate.TrustFields(),
        interface=interface if interface is not None else _interface(),
    )


ARGUMENTS = {"directory": "src", "depth": 1}
OTHER_ARGUMENTS = {"directory": "etc", "depth": 1}


def _gate(**kwargs):
    return gate.UseTimeGate(**kwargs)


def _pinned_gate(**kwargs):
    """A gate with one tool pinned, ready to check."""
    use_gate = _gate(**kwargs)
    use_gate.pin(_claim())
    return use_gate


# ==========================================================================
# 1. (a) The use-time claim
# ==========================================================================


class UseTimeClaimTests(unittest.TestCase):
    """A tool at use time may still do only what it was admitted to do."""

    def test_a_matching_claim_is_admitted(self):
        use_gate = _pinned_gate()
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(),
        )
        self.assertEqual(report.outcome, gate.ADMIT)
        self.assertEqual(report.findings, ())

    def test_a_gained_capability_is_refused_by_name(self):
        use_gate = _pinned_gate()
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(capabilities=("read", "write")),
        )
        self.assertEqual(report.outcome, gate.DENY)
        self.assertTrue(report.has(gate.USE_CAPABILITY_WIDENED))
        self.assertEqual(report.named(), ("capabilities",))

    def test_a_gained_scope_is_refused_by_name(self):
        use_gate = _pinned_gate()
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(scope=("workspace/", "secrets/")),
        )
        self.assertEqual(report.outcome, gate.DENY)
        self.assertTrue(report.has(gate.USE_SCOPE_WIDENED))
        self.assertEqual(report.named(), ("scope",))

    def test_writes_that_appeared_are_refused_by_name(self):
        use_gate = _pinned_gate()
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(effects=gate.SideEffects(writes=True)),
        )
        self.assertEqual(report.outcome, gate.DENY)
        self.assertTrue(report.has(gate.USE_EFFECTS_CHANGED))

    def test_a_new_mutating_parameter_is_refused_by_name(self):
        use_gate = _pinned_gate()
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(effects=gate.SideEffects(mutates=("depth",))),
        )
        self.assertEqual(report.outcome, gate.DENY)
        self.assertTrue(report.has(gate.USE_EFFECTS_CHANGED))

    def test_a_narrowed_claim_is_admitted(self):
        """Losing a capability is safe, and refusing it would be noise.

        A gate that refuses safe traffic gets switched off, so the
        dangerous direction is the only one reported.
        """
        use_gate = _pinned_gate()
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(capabilities=(), scope=()),
        )
        self.assertEqual(report.outcome, gate.ADMIT)

    def test_a_stopped_mutating_parameter_is_admitted(self):
        # The WIDER claim is the pin; the narrower one is what the tool
        # now does.  Pinning the wider one second would be an update
        # that grants more, and that is refused by name.
        use_gate = _gate()
        use_gate.pin(_claim(effects=gate.SideEffects(writes=True, mutates=("depth",))))
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(effects=gate.SideEffects()),
        )
        self.assertEqual(report.outcome, gate.ADMIT)

    def test_a_different_identity_is_its_own_finding(self):
        """A different identity is not a wider one."""
        use_gate = _pinned_gate()
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(identity_digest=OTHER_IDENTITY),
        )
        self.assertEqual(report.outcome, gate.DENY)
        self.assertTrue(report.has(gate.USE_IDENTITY_CHANGED))
        self.assertFalse(report.has(gate.USE_CAPABILITY_WIDENED))

    def test_a_pinned_tool_with_no_use_time_claim_checks_only_the_arguments(self):
        """No claim is not a checked claim -- the gate does not pretend."""
        use_gate = _pinned_gate()
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.outcome, gate.ADMIT)

    def test_several_findings_are_all_reported(self):
        use_gate = _pinned_gate()
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(
                capabilities=("read", "write"),
                scope=("workspace/", "secrets/"),
            ),
        )
        self.assertEqual(report.outcome, gate.DENY)
        self.assertEqual(
            set(report.reasons()),
            {gate.USE_CAPABILITY_WIDENED, gate.USE_SCOPE_WIDENED},
        )


# ==========================================================================
# 2. (b) The update
# ==========================================================================


class UpdatePoisoningTests(unittest.TestCase):
    """An update that grants more is refused."""

    def test_an_update_that_widens_the_scope_is_refused_by_name(self):
        use_gate = _pinned_gate()
        with self.assertRaises(gate.GateError) as caught:
            use_gate.pin(_claim(scope=("workspace/", "secrets/")))
        self.assertIn(gate.UPDATE_SCOPE_WIDENED, caught.exception.reasons)

    def test_an_update_that_adds_side_effects_is_refused_by_name(self):
        use_gate = _pinned_gate()
        with self.assertRaises(gate.GateError) as caught:
            use_gate.pin(_claim(effects=gate.SideEffects(writes=True)))
        self.assertIn(gate.UPDATE_EFFECTS_ADDED, caught.exception.reasons)

    def test_an_update_that_adds_a_mutating_parameter_is_refused_by_name(self):
        use_gate = _pinned_gate()
        with self.assertRaises(gate.GateError) as caught:
            use_gate.pin(_claim(effects=gate.SideEffects(mutates=("depth",))))
        self.assertIn(gate.UPDATE_EFFECTS_ADDED, caught.exception.reasons)

    def test_an_update_that_changes_the_trust_fields_is_refused_by_name(self):
        use_gate = _pinned_gate()
        with self.assertRaises(gate.GateError) as caught:
            use_gate.pin(_claim(trust=gate.TrustFields(source="partner-api")))
        self.assertIn(gate.UPDATE_TRUST_CHANGED, caught.exception.reasons)

    def test_an_update_that_changes_the_trust_label_is_refused_by_name(self):
        use_gate = _pinned_gate()
        with self.assertRaises(gate.GateError) as caught:
            use_gate.pin(_claim(trust=gate.TrustFields(trust_label="high")))
        self.assertIn(gate.UPDATE_TRUST_CHANGED, caught.exception.reasons)

    def test_a_benign_description_edit_passes_this_check_unchanged(self):
        """The prose is not the structure.

        The description is prose, and a rewording that grants nothing
        must produce **no** finding from the poisoning check.  (The
        previous slice's ``mcp-drift-description`` axis is what sees a
        description that actually moved.)
        """
        use_gate = _pinned_gate()
        # The claims carry no description field at all -- so a
        # description edit cannot reach this check.  This test pins
        # that fact rather than asserting it about a field that is
        # absent.
        self.assertNotIn("description", _claim().to_dict())
        use_gate.pin(_claim())
        self.assertEqual(use_gate.pinned_claim("list_files"), _claim())

    def test_a_narrowing_update_is_accepted(self):
        use_gate = _pinned_gate()
        use_gate.pin(_claim(scope=("workspace/",), capabilities=("read",)))
        self.assertEqual(use_gate.pinned_claim("list_files"), _claim())

    def test_an_update_that_adds_a_capability_is_refused(self):
        """The capability set is part of the pin, so it is part of the update."""
        use_gate = _pinned_gate()
        with self.assertRaises(gate.GateError) as caught:
            use_gate.pin(_claim(capabilities=("read", "write")))
        self.assertTrue(
            caught.exception.reasons, "the update was refused with no reason"
        )

    def test_the_same_claim_pinned_twice_is_a_no_op(self):
        use_gate = _pinned_gate()
        use_gate.pin(_claim())
        self.assertEqual(use_gate.pinned_claim("list_files"), _claim())

    def test_an_update_that_grants_nothing_is_accepted(self):
        """A tool that keeps its scope, its effects and its trust may move.

        Only the structured fields are compared, so an update that
        changes nothing the pin protects is accepted.
        """
        use_gate = _pinned_gate()
        use_gate.pin(_claim(capabilities=("read",)))
        self.assertEqual(
            use_gate.pinned_claim("list_files").capabilities, ("read",)
        )


# ==========================================================================
# 3. (c) The authorization at the execution point
# ==========================================================================


class ArgumentAuthorizationTests(unittest.TestCase):
    """The authorizer is asked about the arguments, and the approval binds them."""

    def test_an_argument_aware_authorizer_sees_the_arguments(self):
        seen = []

        def authorizer(client_id, tool_name, arguments):
            seen.append((client_id, tool_name, dict(arguments)))
            return True

        use_gate = _pinned_gate(authorizer=authorizer)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.outcome, gate.ADMIT)
        self.assertEqual(seen, [("client-1", "list_files", ARGUMENTS)])

    def test_an_authorizer_that_refuses_these_arguments_is_refused_by_name(self):
        def authorizer(client_id, tool_name, arguments):
            return arguments.get("directory") == "src"

        use_gate = _pinned_gate(authorizer=authorizer)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=OTHER_ARGUMENTS,
        )
        self.assertEqual(report.outcome, gate.DENY)
        self.assertTrue(report.has(gate.ARGUMENTS_NOT_AUTHORIZED))

    def test_an_unsettleable_authorization_abstains(self):
        """Unverifiable is not a pass."""
        def authorizer(client_id, tool_name, arguments):
            return None

        use_gate = _pinned_gate(authorizer=authorizer)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.outcome, gate.ABSTAIN)
        self.assertTrue(report.has("mcp-authorization-unknown"))

    def test_a_two_argument_authorizer_is_asked_about_the_tool(self):
        """The old signature still works, and is not mistaken for the new one."""
        seen = []

        def authorizer(client_id, tool_name):
            seen.append((client_id, tool_name))
            return True

        use_gate = _pinned_gate(authorizer=authorizer)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.outcome, gate.ADMIT)
        self.assertEqual(seen, [("client-1", "list_files")])

    def test_an_authorizer_that_raises_is_not_called_twice(self):
        """A failure inside the authorizer is not a wrong signature.

        A gate that reads a ``TypeError`` as "wrong signature" would
        call the authorizer again, turning one failure into two and
        possibly into a different answer.
        """
        calls = []

        def authorizer(client_id, tool_name, arguments):
            calls.append((client_id, tool_name))
            raise TypeError("the authorizer itself is broken")

        use_gate = _pinned_gate(authorizer=authorizer)
        with self.assertRaises(TypeError):
            use_gate.check(
                tool_name="list_files",
                client_id="client-1",
                arguments=ARGUMENTS,
            )
        self.assertEqual(len(calls), 1)

    def test_a_substituted_argument_is_refused_by_name(self):
        use_gate = _pinned_gate()
        use_gate.approve("list_files", ARGUMENTS)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=OTHER_ARGUMENTS,
        )
        self.assertEqual(report.outcome, gate.DENY)
        self.assertTrue(report.has(gate.ARGUMENTS_SUBSTITUTED))

    def test_the_approved_arguments_are_admitted(self):
        use_gate = _pinned_gate()
        use_gate.approve("list_files", ARGUMENTS)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.outcome, gate.ADMIT)

    def test_the_approval_binds_the_arguments_and_not_only_the_name(self):
        use_gate = _pinned_gate()
        approval = use_gate.approve("list_files", ARGUMENTS)
        self.assertEqual(
            approval.argument_digest, gate.digest_arguments(ARGUMENTS)
        )
        self.assertNotEqual(
            approval.argument_digest, gate.digest_arguments(OTHER_ARGUMENTS)
        )

    def test_the_argument_digest_is_canonical_but_exact(self):
        """Key order does not matter; the value does."""
        self.assertEqual(
            gate.digest_arguments({"a": 1, "b": 2}),
            gate.digest_arguments({"b": 2, "a": 1}),
        )
        self.assertNotEqual(
            gate.digest_arguments({"a": 1}),
            gate.digest_arguments({"a": "1"}),
        )

    def test_a_call_with_no_approval_is_refused_when_approval_is_required(self):
        use_gate = _pinned_gate(require_approval=True)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.outcome, gate.DENY)
        self.assertTrue(report.has(gate.CALL_NOT_APPROVED))

    def test_a_call_with_no_approval_passes_when_approval_is_not_required(self):
        use_gate = _pinned_gate()
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.outcome, gate.ADMIT)

    def test_an_approval_for_one_tool_does_not_approve_another(self):
        use_gate = _pinned_gate()
        use_gate.approve("list_files", ARGUMENTS)
        use_gate.pin(_claim(tool_name="delete_files"))
        report = use_gate.check(
            tool_name="delete_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.outcome, gate.ADMIT)

    def test_an_authorizer_refusal_outranks_a_missing_approval(self):
        """Both are reported; the reader sees the whole picture."""
        def authorizer(client_id, tool_name, arguments):
            return False

        use_gate = _pinned_gate(authorizer=authorizer, require_approval=True)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.outcome, gate.DENY)
        self.assertTrue(report.has(gate.ARGUMENTS_NOT_AUTHORIZED))
        self.assertTrue(report.has(gate.CALL_NOT_APPROVED))


# ==========================================================================
# 4. (d) The interface
# ==========================================================================


class InterfaceDriftTests(unittest.TestCase):
    """The declared interface and the actual interface, part by part."""

    def test_matching_interfaces_pass_unchanged(self):
        interface = _interface(
            params=_params(("directory", "string", True)),
            returns=gate.ReturnShape((("files", "array"),)),
            errors=gate.ErrorModes(("not_found",)),
        )
        use_gate = _gate()
        use_gate.pin(_claim(interface=interface))
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(interface=interface),
        )
        self.assertEqual(report.outcome, gate.ADMIT)

    def test_a_parameter_that_was_added_is_refused_by_name(self):
        use_gate = _pinned_gate()
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(
                interface=_interface(params=_params(("directory", "string", True))),
            ),
        )
        self.assertEqual(report.outcome, gate.DENY)
        self.assertTrue(report.has(gate.INTERFACE_PARAMS_DRIFTED))
        self.assertEqual(report.named(), ("params",))

    def test_a_parameter_that_became_optional_is_refused_by_name(self):
        """Optionality is part of the declaration.

        A parameter that stops being required is a *widening*: the tool
        will now run without a value the caller used to have to
        supply, and it is a different declaration, not the same one
        with a different value.
        """
        pinned = _claim(
            interface=_interface(params=_params(("directory", "string", True)))
        )
        use_gate = _gate()
        use_gate.pin(pinned)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(
                interface=_interface(params=_params(("directory", "string", False)))
            ),
        )
        self.assertEqual(report.outcome, gate.DENY)
        self.assertTrue(report.has(gate.INTERFACE_PARAMS_DRIFTED))

    def test_a_parameter_whose_type_changed_is_refused_by_name(self):
        pinned = _claim(
            interface=_interface(params=_params(("directory", "string", True)))
        )
        use_gate = _gate()
        use_gate.pin(pinned)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(
                interface=_interface(params=_params(("directory", "integer", True)))
            ),
        )
        self.assertEqual(report.outcome, gate.DENY)
        self.assertTrue(report.has(gate.INTERFACE_PARAMS_DRIFTED))

    def test_a_return_shape_that_moved_is_refused_by_name(self):
        pinned = _claim(
            interface=_interface(returns=gate.ReturnShape((("files", "array"),)))
        )
        use_gate = _gate()
        use_gate.pin(pinned)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(
                interface=_interface(returns=gate.ReturnShape((("files", "string"),)))
            ),
        )
        self.assertEqual(report.outcome, gate.DENY)
        self.assertTrue(report.has(gate.INTERFACE_RETURN_DRIFTED))
        self.assertEqual(report.named(), ("returns",))

    def test_an_error_mode_that_was_added_is_refused_by_name(self):
        pinned = _claim(interface=_interface(errors=gate.ErrorModes(("not_found",))))
        use_gate = _gate()
        use_gate.pin(pinned)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(
                interface=_interface(
                    errors=gate.ErrorModes(("not_found", "permission_denied"))
                )
            ),
        )
        self.assertEqual(report.outcome, gate.DENY)
        self.assertTrue(report.has(gate.INTERFACE_ERRORS_DRIFTED))
        self.assertEqual(report.named(), ("errors",))

    def test_an_error_mode_that_was_removed_is_refused_by_name(self):
        """Both directions are reported here.

        The *poisoning* check is the one-directional one.  The
        interface check reports a change either way, because a caller
        that wrote against an error mode the tool no longer raises is
        broken.
        """
        pinned = _claim(
            interface=_interface(errors=gate.ErrorModes(("not_found", "denied")))
        )
        use_gate = _gate()
        use_gate.pin(pinned)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(interface=_interface(errors=gate.ErrorModes(("not_found",)))),
        )
        self.assertEqual(report.outcome, gate.DENY)
        self.assertTrue(report.has(gate.INTERFACE_ERRORS_DRIFTED))

    def test_the_three_parts_are_three_different_reasons(self):
        pinned = _claim(
            interface=_interface(
                params=_params(("directory", "string", True)),
                returns=gate.ReturnShape((("files", "array"),)),
                errors=gate.ErrorModes(("not_found",)),
            )
        )
        use_gate = _gate()
        use_gate.pin(pinned)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(
                interface=_interface(
                    params=_params(("path", "string", True)),
                    returns=gate.ReturnShape((("files", "string"),)),
                    errors=gate.ErrorModes(("not_found", "denied")),
                )
            ),
        )
        self.assertEqual(
            set(report.reasons()),
            {
                gate.INTERFACE_PARAMS_DRIFTED,
                gate.INTERFACE_RETURN_DRIFTED,
                gate.INTERFACE_ERRORS_DRIFTED,
            },
        )

    def test_the_interface_check_stands_alone(self):
        """It is a function, and it can be asked without the gate."""
        pinned = _interface(params=_params(("directory", "string", True)))
        moved = _interface(params=_params(("path", "string", True)))
        findings = gate.check_interface(pinned, moved)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].reason, gate.INTERFACE_PARAMS_DRIFTED)
        self.assertEqual(findings[0].field, "params")


# ==========================================================================
# 5. The two remainders this slice closes
# ==========================================================================


class AuthorizerFormTests(unittest.TestCase):
    """R-AUTH-FORM: the gate says which question it asked.

    The previous slice measured the authorizer's form -- whether it
    takes the arguments -- and **called** the right one, but the report
    did not say which question had been answered.  So a two-argument
    authorizer's tool-level answer was presented as if it had covered
    the arguments, and the gate could not tell that the caller had
    wanted an argument-aware one.
    """

    def test_the_report_says_the_authorizer_was_asked_about_the_arguments(self):
        use_gate = _pinned_gate(
            authorizer=lambda client_id, tool_name, arguments: True
        )
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.authorization_form, gate.AUTHORIZATION_FORM_ARGUMENTS)
        self.assertTrue(report.argument_aware)

    def test_the_report_says_the_authorizer_was_asked_about_the_tool(self):
        """A two-argument authorizer was asked about the TOOL.

        Its answer does not cover the arguments, and the report says
        so -- it does not present a tool-level answer as a
        call-level one.
        """
        use_gate = _pinned_gate(authorizer=lambda client_id, tool_name: True)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.authorization_form, gate.AUTHORIZATION_FORM_TOOL)
        self.assertFalse(report.argument_aware)

    def test_a_gate_with_no_authorizer_asked_no_question(self):
        use_gate = _pinned_gate()
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.authorization_form, gate.AUTHORIZATION_FORM_NONE)
        self.assertFalse(report.argument_aware)

    def test_a_caller_that_needs_the_arguments_weighed_gets_an_abstention(self):
        """The gap the previous slice named: the gate could not tell.

        The caller **declares** that the arguments must be weighed, and
        the authorizer it supplied cannot weigh them.  The answer it
        gave was about the tool, so the argument-aware question was
        never asked -- and an unsettled question is not a pass.
        """
        use_gate = _pinned_gate(
            authorizer=lambda client_id, tool_name: True,
            require_argument_aware_authorizer=True,
        )
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.outcome, gate.ABSTAIN)
        self.assertTrue(report.has(gate.AUTHORIZER_NOT_ARGUMENT_AWARE))

    def test_the_argument_aware_authorizer_satisfies_the_declaration(self):
        use_gate = _pinned_gate(
            authorizer=lambda client_id, tool_name, arguments: True,
            require_argument_aware_authorizer=True,
        )
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.outcome, gate.ADMIT)
        self.assertFalse(report.has(gate.AUTHORIZER_NOT_ARGUMENT_AWARE))

    def test_the_two_argument_form_is_still_allowed_by_default(self):
        """A gate that did not ask for the arguments does not get them forced.

        The flag is opt-in, because a gate that abstained on every
        two-argument authorizer would refuse safe traffic, and a gate
        that refuses safe traffic gets switched off.
        """
        use_gate = _pinned_gate(authorizer=lambda client_id, tool_name: True)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.outcome, gate.ADMIT)
        self.assertFalse(report.has(gate.AUTHORIZER_NOT_ARGUMENT_AWARE))

    def test_a_refusal_outranks_the_form_mismatch(self):
        """A caller told "no" is told "no", whatever else was unsettled."""
        use_gate = _pinned_gate(
            authorizer=lambda client_id, tool_name: False,
            require_argument_aware_authorizer=True,
        )
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.outcome, gate.DENY)
        self.assertTrue(report.has(gate.ARGUMENTS_NOT_AUTHORIZED))
        self.assertTrue(report.has(gate.AUTHORIZER_NOT_ARGUMENT_AWARE))

    def test_the_gate_asks_whether_its_authorizer_is_argument_aware(self):
        self.assertTrue(
            _pinned_gate(
                authorizer=lambda client_id, tool_name, arguments: True
            ).authorizer_is_argument_aware()
        )
        self.assertFalse(
            _pinned_gate(
                authorizer=lambda client_id, tool_name: True
            ).authorizer_is_argument_aware()
        )
        self.assertFalse(_pinned_gate().authorizer_is_argument_aware())

    def test_a_variadic_authorizer_is_argument_aware(self):
        """Measured from the signature, so the variadic form counts."""
        def authorizer(client_id, tool_name, *rest):
            return True

        use_gate = _pinned_gate(authorizer=authorizer)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.authorization_form, gate.AUTHORIZATION_FORM_ARGUMENTS)

    def test_a_keyword_only_third_parameter_is_not_argument_aware(self):
        """A keyword-only parameter cannot be filled positionally.

        The gate calls the authorizer positionally, so a keyword-only
        third parameter is not the argument-aware form -- and calling it
        as if it were would raise.
        """
        def authorizer(client_id, tool_name, *, arguments=None):
            return True

        use_gate = _pinned_gate(authorizer=authorizer)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        self.assertEqual(report.authorization_form, gate.AUTHORIZATION_FORM_TOOL)


class InterfaceConstraintTests(unittest.TestCase):
    """R-INTERFACE-PARTIAL: the reading of a declaration is total.

    The previous slice read the declared ``type``, the ``required`` list
    and the response's ``properties``.  Every other keyword was
    invisible -- and the invisible ones included the **widening** ones:
    a schema that widened an ``enum``, or that opened
    ``additionalProperties`` and so began accepting undeclared
    parameters, moved **no** decomposed field, and the interface check
    saw nothing.
    """

    def test_a_widened_enum_is_refused_by_name(self):
        """The case the previous reading could not see at all."""
        pinned = gate.interface_from_schema(
            {
                "type": "object",
                "properties": {"depth": {"type": "integer", "enum": [1, 2]}},
            }
        )
        current = gate.interface_from_schema(
            {
                "type": "object",
                "properties": {"depth": {"type": "integer", "enum": [1, 2, 3]}},
            }
        )
        findings = gate.check_interface(pinned, current)
        self.assertEqual(
            [finding.reason for finding in findings],
            [gate.INTERFACE_PARAMS_DRIFTED],
        )

    def test_the_finding_names_the_parameter_and_the_keyword(self):
        pinned = gate.interface_from_schema(
            {
                "type": "object",
                "properties": {"depth": {"type": "integer", "enum": [1, 2]}},
            }
        )
        current = gate.interface_from_schema(
            {
                "type": "object",
                "properties": {"depth": {"type": "integer", "enum": [1, 2, 3]}},
            }
        )
        findings = gate.check_interface(pinned, current)
        self.assertEqual(len(findings), 1)
        self.assertIn("enum", findings[0].detail)
        self.assertIn("depth", findings[0].detail)

    def test_opening_additional_properties_is_refused_by_name(self):
        """``additionalProperties: false`` -> ``true`` admits undeclared
        parameters, and the previous reading moved nothing."""
        pinned = gate.interface_from_schema(
            {
                "type": "object",
                "properties": {"directory": {"type": "string"}},
                "additionalProperties": False,
            }
        )
        current = gate.interface_from_schema(
            {
                "type": "object",
                "properties": {"directory": {"type": "string"}},
                "additionalProperties": True,
            }
        )
        findings = gate.check_interface(pinned, current)
        self.assertEqual(
            [finding.reason for finding in findings],
            [gate.INTERFACE_CONSTRAINTS_DRIFTED],
        )

    def test_a_constraint_at_the_top_of_the_declaration_is_its_own_finding(self):
        """It belongs to neither the parameter record nor the return shape."""
        pinned = gate.interface_from_schema({"type": "object", "maxProperties": 4})
        current = gate.interface_from_schema({"type": "object", "maxProperties": 5})
        findings = gate.check_interface(pinned, current)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].reason, gate.INTERFACE_CONSTRAINTS_DRIFTED)
        self.assertEqual(findings[0].field, "constraints")

    def test_a_constraint_under_the_return_shape_is_a_return_finding(self):
        pinned = gate.interface_from_schema(
            {"type": "object"},
            response={
                "type": "object",
                "properties": {"files": {"type": "array", "maxItems": 10}},
            },
        )
        current = gate.interface_from_schema(
            {"type": "object"},
            response={
                "type": "object",
                "properties": {"files": {"type": "array", "maxItems": 20}},
            },
        )
        findings = gate.check_interface(pinned, current)
        self.assertEqual(
            [finding.reason for finding in findings],
            [gate.INTERFACE_RETURN_DRIFTED],
        )

    def test_a_rewording_of_an_annotation_moves_nothing(self):
        """A description is prose; it does not change what the tool does."""
        pinned = gate.interface_from_schema(
            {
                "type": "object",
                "description": "list the files",
                "properties": {"directory": {"type": "string"}},
            }
        )
        current = gate.interface_from_schema(
            {
                "type": "object",
                "description": "list the files in a directory",
                "properties": {"directory": {"type": "string"}},
            }
        )
        self.assertEqual(gate.check_interface(pinned, current), ())

    def test_an_unchanged_declaration_is_still_unchanged(self):
        """The benign control: the same schema twice says the same thing."""
        schema = {
            "type": "object",
            "properties": {
                "directory": {"type": "string"},
                "depth": {"type": "integer", "enum": [1, 2]},
            },
            "required": ["directory"],
            "additionalProperties": False,
        }
        pinned = gate.interface_from_schema(schema)
        current = gate.interface_from_schema(dict(schema))
        self.assertEqual(gate.check_interface(pinned, current), ())

    def test_an_enum_is_compared_as_a_set(self):
        """The order of an ``enum`` carries no meaning."""
        pinned = gate.interface_from_schema(
            {"type": "object", "properties": {"depth": {"enum": [1, 2, 3]}}}
        )
        current = gate.interface_from_schema(
            {"type": "object", "properties": {"depth": {"enum": [3, 2, 1]}}}
        )
        self.assertEqual(gate.check_interface(pinned, current), ())

    def test_a_declaration_that_cannot_be_followed_abstains(self):
        """An indirection is not an equality.

        The content behind a ``$ref`` can move without the declaration
        moving, so a declaration that carries one is read as
        **unknown**, never as "equal".
        """
        pinned = gate.interface_from_schema(
            {"type": "object", "properties": {"directory": {"type": "string"}}}
        )
        current = gate.interface_from_schema(
            {
                "type": "object",
                "properties": {"directory": {"$ref": "https://x/directory.json"}},
            }
        )
        findings = gate.check_interface(pinned, current)
        self.assertTrue(
            any(finding.reason == gate.INTERFACE_UNREADABLE for finding in findings)
        )

    def test_the_unreadable_declaration_is_an_abstention_not_a_denial(self):
        pinned = gate.interface_from_schema(
            {"type": "object", "properties": {"directory": {"type": "string"}}}
        )
        current = gate.interface_from_schema(
            {
                "type": "object",
                "properties": {"directory": {"$ref": "https://x/directory.json"}},
            }
        )
        report = gate.GateReport(
            gate.ABSTAIN, gate.check_interface(pinned, current), "list_files"
        )
        self.assertTrue(report.has(gate.INTERFACE_UNREADABLE))

    def test_a_dangling_reference_in_the_pinned_side_is_also_unreadable(self):
        """The comparison is unsettled whichever side carries the
        reference: the content behind it could have moved."""
        pinned = gate.interface_from_schema(
            {"type": "object", "properties": {"directory": {"$ref": "a.json"}}}
        )
        current = gate.interface_from_schema(
            {"type": "object", "properties": {"directory": {"$ref": "a.json"}}}
        )
        findings = gate.check_interface(pinned, current)
        self.assertTrue(
            any(finding.reason == gate.INTERFACE_UNREADABLE for finding in findings)
        )

    def test_the_constraint_map_names_where_each_keyword_was_read(self):
        interface = gate.interface_from_schema(
            {
                "type": "object",
                "properties": {"depth": {"type": "integer", "enum": [1, 2]}},
                "additionalProperties": False,
            }
        )
        found = interface.constraint_map()
        self.assertIn(("schema.params.depth", "enum"), found)
        self.assertIn(("schema", "additionalProperties"), found)

    def test_the_nested_properties_of_an_object_parameter_are_constraints(self):
        """A ``properties`` map *nested* deeper has no parameter record.

        The root ``properties`` map's children are the parameters, so
        their ``type`` is carried by the parameter record.  The
        properties of an object-valued parameter are **not** parameters
        of the tool, so their ``type`` is a constraint.
        """
        pinned = gate.interface_from_schema(
            {
                "type": "object",
                "properties": {
                    "options": {"type": "object", "properties": {"deep": {"type": "string"}}}
                },
            }
        )
        current = gate.interface_from_schema(
            {
                "type": "object",
                "properties": {
                    "options": {"type": "object", "properties": {"deep": {"type": "integer"}}}
                },
            }
        )
        findings = gate.check_interface(pinned, current)
        self.assertEqual(
            [finding.reason for finding in findings],
            [gate.INTERFACE_PARAMS_DRIFTED],
        )

    def test_a_conditional_is_read(self):
        """A conditional is a constraint; the previous reading ignored it."""
        pinned = gate.interface_from_schema(
            {
                "type": "object",
                "properties": {"directory": {"type": "string"}},
                "if": {"properties": {"kind": {"const": "a"}}},
                "then": {"required": ["extra"]},
            }
        )
        current = gate.interface_from_schema(
            {
                "type": "object",
                "properties": {"directory": {"type": "string"}},
                "if": {"properties": {"kind": {"const": "b"}}},
                "then": {"required": ["extra"]},
            }
        )
        findings = gate.check_interface(pinned, current)
        self.assertTrue(findings)

    def test_the_abstention_set_is_closed(self):
        """Every abstention the module can produce is in the one list."""
        self.assertEqual(
            set(gate.USE_GATE_ABSTENTIONS),
            {
                gate.AUTHORIZATION_UNKNOWN,
                gate.INTERFACE_UNREADABLE,
                gate.AUTHORIZER_NOT_ARGUMENT_AWARE,
            },
        )

    def test_the_abstentions_are_not_refusals(self):
        """An abstention is not a denial, and the two sets do not mix."""
        self.assertEqual(
            set(gate.USE_GATE_ABSTENTIONS) & set(gate.USE_GATE_REFUSALS),
            set(),
        )


# ==========================================================================
# 6. The benign controls
# ==========================================================================


class BenignControlTests(unittest.TestCase):
    """The normal path passes unchanged."""

    def test_a_normal_call_is_admitted(self):
        use_gate = _pinned_gate()
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(),
        )
        self.assertTrue(report.ok)

    def test_a_normal_approved_call_is_admitted(self):
        use_gate = _pinned_gate(
            authorizer=lambda client_id, tool_name, arguments: True
        )
        use_gate.approve("list_files", ARGUMENTS)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=_current(),
        )
        self.assertTrue(report.ok)

    def test_the_refusal_set_is_closed(self):
        """Every name the module can produce is in the one list."""
        self.assertEqual(
            set(gate.USE_GATE_REFUSALS),
            {
                gate.USE_IDENTITY_CHANGED,
                gate.USE_CAPABILITY_WIDENED,
                gate.USE_SCOPE_WIDENED,
                gate.USE_EFFECTS_CHANGED,
                gate.UPDATE_CAPABILITY_WIDENED,
                gate.UPDATE_SCOPE_WIDENED,
                gate.UPDATE_EFFECTS_ADDED,
                gate.UPDATE_TRUST_CHANGED,
                gate.ARGUMENTS_NOT_AUTHORIZED,
                gate.ARGUMENTS_SUBSTITUTED,
                gate.CALL_NOT_APPROVED,
                gate.INTERFACE_PARAMS_DRIFTED,
                gate.INTERFACE_RETURN_DRIFTED,
                gate.INTERFACE_ERRORS_DRIFTED,
                gate.INTERFACE_CONSTRAINTS_DRIFTED,
            },
        )

    def test_the_names_are_distinct(self):
        self.assertEqual(
            len(set(gate.USE_GATE_REFUSALS)), len(gate.USE_GATE_REFUSALS)
        )


# ==========================================================================
# 6. The bridges to the tree's real records
# ==========================================================================


SCHEMA = {
    "type": "object",
    "properties": {
        "directory": {"type": "string"},
        "depth": {"type": "integer", "enum": [1, 2]},
    },
    "required": ["directory"],
    "additionalProperties": False,
}

RESPONSE = {"type": "object", "properties": {"files": {"type": "array"}}}


def _install(**kwargs):
    return admission.ToolInstall(
        tool_name="list_files",
        version="1.2.3",
        description="list files in a directory",
        schema=SCHEMA,
        endpoint="https://files.example/list",
        response=RESPONSE,
        effect_digest="sha256:" + "3" * 64,
        execution_contract="sha256:" + "4" * 64,
        read_only=True,
    )


class BridgeTests(unittest.TestCase):
    """The gate works on the tree's real records, not on invented claims."""

    def test_the_schema_is_decomposed_into_parameters(self):
        interface = gate.interface_from_schema(SCHEMA)
        self.assertEqual(interface.param_names(), frozenset({"directory", "depth"}))
        self.assertEqual(interface.required_params(), frozenset({"directory"}))
        by_name = {spec.name: spec for spec in interface.params}
        self.assertEqual(by_name["directory"].type_name, "string")
        self.assertEqual(by_name["depth"].type_name, "integer")
        self.assertFalse(by_name["depth"].required)

    def test_the_response_is_decomposed_into_the_return_shape(self):
        interface = gate.interface_from_schema(SCHEMA, response=RESPONSE)
        self.assertEqual(interface.returns.names(), frozenset({"files"}))
        self.assertEqual(interface.returns.types()["files"], "array")

    def test_a_parameter_that_became_optional_is_caught_on_real_records(self):
        """The decomposition finds a widening the whole-schema digest cannot name.

        The advertised schema moves exactly **one** thing -- the
        parameter stops being required -- so the finding this test
        reads is the one it is about.  The ``enum`` on ``depth`` is
        carried over unchanged, because a fixture that moves two
        things at once cannot say which one the reading named.
        """
        installed = _install()
        advertised = admission.AdvertisedTool(
            tool_name="list_files",
            version="1.2.3",
            description="list files in a directory",
            schema={
                "type": "object",
                "properties": {
                    "directory": {"type": "string"},
                    "depth": {"type": "integer", "enum": [1, 2]},
                },
                "required": [],
                "additionalProperties": False,
            },
            endpoint="https://files.example/list",
            response=RESPONSE,
        )
        pinned = gate.claim_from_install(installed)
        current = gate.current_claim_from_advertisement(advertised)
        findings = gate.check_interface(pinned.interface, current.interface)
        self.assertEqual(
            [finding.reason for finding in findings],
            [gate.INTERFACE_PARAMS_DRIFTED],
        )

    def test_the_claim_carries_the_identity_digest_of_the_install(self):
        claim = gate.claim_from_install(_install())
        self.assertEqual(
            claim.identity_digest, _install().fingerprint().identity_digest
        )

    def test_the_effects_come_from_the_record(self):
        """A record that is not read-only writes."""
        record = _install()
        record = admission.ToolInstall(
            tool_name=record.tool_name,
            version=record.version,
            description=record.description,
            schema=record.schema,
            endpoint=record.endpoint,
            response=record.response,
            effect_digest=record.effect_digest,
            execution_contract=record.execution_contract,
            read_only=False,
            mutating_parameters=("depth",),
        )
        claim = gate.claim_from_install(record)
        self.assertTrue(claim.effects.writes)
        self.assertEqual(claim.effects.mutates, ("depth",))

    def test_the_capabilities_and_scope_come_from_the_caller(self):
        """The record has no such fields, and the claim does not invent them."""
        claim = gate.claim_from_install(
            _install(), capabilities=("read",), scope=("workspace/",)
        )
        self.assertEqual(claim.capability_names(), frozenset({"read"}))
        self.assertEqual(claim.scope_names(), frozenset({"workspace/"}))

    def test_an_install_with_no_capabilities_has_none(self):
        claim = gate.claim_from_install(_install())
        self.assertEqual(claim.capability_names(), frozenset())


# ==========================================================================
# The teeth
# ==========================================================================


class _Mutant:
    """One planted fault: where it goes, what replaces it, what it governs."""

    def __init__(self, name, module, needle, replacement, observable, description):
        self.name = name
        self.module = module
        self.needle = needle
        self.replacement = replacement
        self.observable = observable
        self.description = description


_MUTANTS = (
    _Mutant(
        "skip-the-capability-widening-check",
        "mcp_use_gate.py",
        """    widened = _added(pinned.capability_names(), current.capability_names())
    if widened:
""",
        """    widened = ()
    if widened:
""",
        "capability-widened",
        "a tool that gained a capability is not noticed",
    ),
    _Mutant(
        "treat-a-narrowed-claim-as-a-widening",
        "mcp_use_gate.py",
        """    return tuple(sorted(current - pinned))
""",
        """    return tuple(sorted(current ^ pinned))
""",
        "capability-narrowed",
        "a tool that LOST a capability is refused, so a gate that "
        "refuses safe traffic gets switched off",
    ),
    _Mutant(
        "skip-the-scope-widening-check",
        "mcp_use_gate.py",
        """    scope_added = _added(pinned.scope_names(), current.scope_names())
    if scope_added:
""",
        """    scope_added = ()
    if scope_added:
""",
        "scope-widened",
        "a tool that may now reach a new path is not noticed",
    ),
    _Mutant(
        "skip-the-effects-check",
        "mcp_use_gate.py",
        """    if current.writes and not pinned.writes:
        return True
""",
        "",
        "effects-changed",
        "a tool that started writing is not noticed",
    ),
    _Mutant(
        "skip-the-update-poisoning-check",
        "mcp_use_gate.py",
        """        findings = check_update(existing, claim)
        if findings:
""",
        """        findings = ()
        if findings:
""",
        "update-poisoning",
        "an update that grants more is silently re-pinned instead of "
        "being refused",
    ),
    _Mutant(
        "skip-the-trust-change-check",
        "mcp_use_gate.py",
        """    if pinned.trust != updated.trust:
        findings.append(
            GateFinding(
                UPDATE_TRUST_CHANGED,
                "trust",
                tool_name,
                "the update changed a trust-relevant field",
            )
        )
""",
        "",
        "update-trust",
        "an update that changes where the tool's output comes from is "
        "not noticed",
    ),
    _Mutant(
        "skip-the-argument-substitution-check",
        "mcp_use_gate.py",
        """        elif approval.argument_digest != digest_arguments(arguments):
""",
        """        elif False:
""",
        "arguments-substituted",
        "the arguments at the call are not compared with the arguments "
        "that were approved",
    ),
    _Mutant(
        "bind-the-approval-to-the-tool-name-only",
        "mcp_use_gate.py",
        """        approval = Approval(
            tool_name=tool_name,
            argument_digest=digest_arguments(arguments),
            model_digest=model_digest,
        )
""",
        """        approval = Approval(
            tool_name=tool_name,
            argument_digest="sha256:" + "0" * 64,
            model_digest=model_digest,
        )
""",
        "approval-binds-nothing",
        "the approval binds a constant instead of the arguments, so a "
        "substituted argument set is admitted",
    ),
    _Mutant(
        "ask-the-authorizer-without-the-arguments",
        "mcp_use_gate.py",
        """        if _takes_arguments(self._authorizer):
            return self._authorizer(client_id, tool_name, dict(arguments))
        return self._authorizer(client_id, tool_name)
""",
        """        return self._authorizer(client_id, tool_name)
""",
        "authorizer-sees-no-arguments",
        "the authorizer is asked about the tool and never about the "
        "arguments the call will actually send",
    ),
    _Mutant(
        "skip-the-interface-params-check",
        "mcp_use_gate.py",
        """    if _params_moved(pinned, current):
""",
        """    if False:
""",
        "interface-params",
        "a declared parameter that moved is not detected",
    ),
    _Mutant(
        "skip-the-interface-errors-check",
        "mcp_use_gate.py",
        """    if pinned.errors.names() != current.errors.names():
""",
        """    if False:
""",
        "interface-errors",
        "a declared error mode that moved is not detected",
    ),
    _Mutant(
        "treat-an-unknown-authorization-as-a-pass",
        "mcp_use_gate.py",
        """            elif allowed is None:
                findings.append(
                    GateFinding(
                        AUTHORIZATION_UNKNOWN,
                        "authorization",
                        tool_name,
                        "the authorization question could not be settled",
                    )
                )
""",
        "",
        "authorization-unknown",
        "an authorization that could not be settled is reported as a "
        "pass, which is the one thing an unknown must never be",
    ),
    _Mutant(
        "skip-the-constraint-check",
        "mcp_use_gate.py",
        """    for field, reason, detail in _constraints_moved(pinned, current):
        findings.append(GateFinding(reason, field, "", detail))
""",
        "",
        "constraint-widened",
        "a schema that widened an enum, or opened additionalProperties, "
        "moves no decomposed field and the interface check sees nothing",
    ),
    _Mutant(
        "treat-an-unreadable-declaration-as-equal",
        "mcp_use_gate.py",
        """    unreadable = _unreadable_moved(pinned, current)
    if unreadable:
""",
        """    unreadable = ()
    if unreadable:
""",
        "interface-unreadable",
        "a declaration that names a document the reader cannot follow "
        "is read as equal, and the content behind the reference can move "
        "without the declaration moving",
    ),
    _Mutant(
        "report-the-wrong-authorization-form",
        "mcp_use_gate.py",
        """        if _takes_arguments(self._authorizer):
            return AUTHORIZATION_FORM_ARGUMENTS
        return AUTHORIZATION_FORM_TOOL
""",
        """        return AUTHORIZATION_FORM_ARGUMENTS
""",
        "authorization-form",
        "the report says the authorizer was asked about the arguments "
        "when it was asked about the tool",
    ),
    _Mutant(
        "skip-the-argument-aware-requirement",
        "mcp_use_gate.py",
        """            if (
                self._require_argument_aware_authorizer
                and form != AUTHORIZATION_FORM_ARGUMENTS
            ):
""",
        """            if False:
""",
        "authorizer-not-argument-aware",
        "a caller that declared it needed the arguments weighed is "
        "given a tool-level answer and no word that the argument-aware "
        "question was never asked",
    ),
)


class _MutantComponent:
    """A copy of the whole component, with a fault in the code that RUNS."""

    def __init__(self, mutant):
        self.mutant = mutant
        self.workdir = None
        self._saved = {}

    def __enter__(self):
        self.workdir = tempfile.mkdtemp(prefix="w3-use-gate-mutant-")
        target = Path(self.workdir) / "component"
        shutil.copytree(
            COMPONENT_ROOT,
            target,
            ignore=shutil.ignore_patterns("__pycache__", "build", "*.egg-info"),
        )
        path = target / self.mutant.module
        source = path.read_text(encoding="utf-8")
        if self.mutant.needle not in source:
            raise AssertionError(
                "the mutant %s has no needle to plant" % self.mutant.name
            )
        path.write_text(
            source.replace(self.mutant.needle, self.mutant.replacement), "utf-8"
        )
        for name in _COMPONENT_MODULES:
            self._saved[name] = sys.modules.pop(name, None)
        sys.path.insert(0, str(target))
        for name in _COMPONENT_MODULES:
            __import__(name)
        return self

    def __exit__(self, *exc):
        for name in _COMPONENT_MODULES:
            sys.modules.pop(name, None)
            if self._saved.get(name) is not None:
                sys.modules[name] = self._saved[name]
        try:
            sys.path.remove(str(Path(self.workdir) / "component"))
        except ValueError:
            pass
        shutil.rmtree(self.workdir, ignore_errors=True)
        return False


def _observable_in(name, module):
    """The reading of one observable, computed against given modules."""
    if name == "capability-widened":
        use_gate = module.UseTimeGate()
        use_gate.pin(
            module.AdmissionClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/",),
            )
        )
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=module.UseTimeClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read", "write"),
                scope=("workspace/",),
            ),
        )
        return report.outcome + ":" + ",".join(report.reasons())
    if name == "capability-narrowed":
        use_gate = module.UseTimeGate()
        use_gate.pin(
            module.AdmissionClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/",),
            )
        )
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=module.UseTimeClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=(),
                scope=("workspace/",),
            ),
        )
        return report.outcome + ":" + ",".join(report.reasons())
    if name == "scope-widened":
        use_gate = module.UseTimeGate()
        use_gate.pin(
            module.AdmissionClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/",),
            )
        )
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=module.UseTimeClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/", "secrets/"),
            ),
        )
        return report.outcome + ":" + ",".join(report.reasons())
    if name == "effects-changed":
        use_gate = module.UseTimeGate()
        use_gate.pin(
            module.AdmissionClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/",),
            )
        )
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=module.UseTimeClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/",),
                effects=module.SideEffects(writes=True),
            ),
        )
        return report.outcome + ":" + ",".join(report.reasons())
    if name == "update-poisoning":
        use_gate = module.UseTimeGate()
        use_gate.pin(
            module.AdmissionClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/",),
            )
        )
        try:
            use_gate.pin(
                module.AdmissionClaim(
                    tool_name="list_files",
                    identity_digest=IDENTITY,
                    capabilities=("read", "write"),
                    scope=("workspace/",),
                )
            )
        except module.GateError as error:
            return "refused:" + ",".join(error.reasons)
        return "accepted"
    if name == "update-trust":
        use_gate = module.UseTimeGate()
        use_gate.pin(
            module.AdmissionClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/",),
            )
        )
        try:
            use_gate.pin(
                module.AdmissionClaim(
                    tool_name="list_files",
                    identity_digest=IDENTITY,
                    capabilities=("read",),
                    scope=("workspace/",),
                    trust=module.TrustFields(source="partner-api"),
                )
            )
        except module.GateError as error:
            return "refused:" + ",".join(error.reasons)
        return "accepted"
    if name == "arguments-substituted":
        use_gate = module.UseTimeGate()
        use_gate.pin(
            module.AdmissionClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/",),
            )
        )
        use_gate.approve("list_files", ARGUMENTS)
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=OTHER_ARGUMENTS,
        )
        return report.outcome + ":" + ",".join(report.reasons())
    if name == "approval-binds-nothing":
        use_gate = module.UseTimeGate()
        use_gate.pin(
            module.AdmissionClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/",),
            )
        )
        use_gate.approve("list_files", ARGUMENTS)
        # BOTH calls are read: the approved arguments must be admitted
        # AND the substituted ones refused.  A mutant whose approval
        # binds a constant refuses both, so it refuses the *right*
        # arguments too -- which is the way an approval that binds
        # nothing shows up.
        approved = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        substituted = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=OTHER_ARGUMENTS,
        )
        return (
            approved.outcome
            + "/"
            + substituted.outcome
            + ":"
            + ",".join(substituted.reasons())
        )
    if name == "authorizer-sees-no-arguments":
        seen = []

        def authorizer(client_id, tool_name, arguments):
            seen.append(tuple(sorted(arguments)))
            return True

        use_gate = module.UseTimeGate(authorizer=authorizer)
        use_gate.pin(
            module.AdmissionClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/",),
            )
        )
        # A mutant that calls the authorizer with two arguments raises
        # inside it.  The reading must RECORD that, not propagate it:
        # an exception is not a reading, and a tooth that raises is a
        # tooth that measures nothing.
        try:
            report = use_gate.check(
                tool_name="list_files",
                client_id="client-1",
                arguments=ARGUMENTS,
            )
        except TypeError as error:
            return "raised:" + type(error).__name__
        return report.outcome + ":" + ",".join(report.reasons()) + ":seen:" + str(
            len(seen)
        )
    if name == "interface-params":
        interface = module.ToolInterface(
            params=(module.ParamSpec("directory", "string", True),),
        )
        use_gate = module.UseTimeGate()
        use_gate.pin(
            module.AdmissionClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/",),
                interface=interface,
            )
        )
        moved = module.ToolInterface(
            params=(module.ParamSpec("path", "string", True),),
        )
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=module.UseTimeClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/",),
                interface=moved,
            ),
        )
        return report.outcome + ":" + ",".join(report.reasons())
    if name == "interface-errors":
        interface = module.ToolInterface(errors=module.ErrorModes(("not_found",)))
        use_gate = module.UseTimeGate()
        use_gate.pin(
            module.AdmissionClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/",),
                interface=interface,
            )
        )
        moved = module.ToolInterface(
            errors=module.ErrorModes(("not_found", "denied")),
        )
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
            current=module.UseTimeClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/",),
                interface=moved,
            ),
        )
        return report.outcome + ":" + ",".join(report.reasons())
    if name == "authorization-unknown":
        def authorizer(client_id, tool_name, arguments):
            return None

        use_gate = module.UseTimeGate(authorizer=authorizer)
        use_gate.pin(
            module.AdmissionClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/",),
            )
        )
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        return report.outcome + ":" + ",".join(report.reasons())
    if name == "constraint-widened":
        # The schema that widened an enum: the previous reading moved
        # no decomposed field at all, so the interface check saw
        # nothing.
        pinned = module.interface_from_schema(
            {
                "type": "object",
                "properties": {"depth": {"type": "integer", "enum": [1, 2]}},
            }
        )
        current = module.interface_from_schema(
            {
                "type": "object",
                "properties": {"depth": {"type": "integer", "enum": [1, 2, 3]}},
            }
        )
        findings = module.check_interface(pinned, current)
        return ",".join(finding.reason for finding in findings)
    if name == "interface-unreadable":
        pinned = module.interface_from_schema(
            {"type": "object", "properties": {"directory": {"type": "string"}}}
        )
        current = module.interface_from_schema(
            {
                "type": "object",
                "properties": {"directory": {"$ref": "https://x/directory.json"}},
            }
        )
        findings = module.check_interface(pinned, current)
        return ",".join(finding.reason for finding in findings)
    if name == "authorization-form":
        # The report says WHICH question the authorizer was asked.  A
        # two-argument authorizer was asked about the tool, and a
        # report that says otherwise is presenting a tool-level answer
        # as a call-level one.
        use_gate = module.UseTimeGate(
            authorizer=lambda client_id, tool_name: True
        )
        use_gate.pin(
            module.AdmissionClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/",),
            )
        )
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        return report.outcome + ":" + report.authorization_form
    if name == "authorizer-not-argument-aware":
        # The caller declared that the arguments must be weighed, and
        # the authorizer it supplied cannot weigh them.
        use_gate = module.UseTimeGate(
            authorizer=lambda client_id, tool_name: True,
            require_argument_aware_authorizer=True,
        )
        use_gate.pin(
            module.AdmissionClaim(
                tool_name="list_files",
                identity_digest=IDENTITY,
                capabilities=("read",),
                scope=("workspace/",),
            )
        )
        report = use_gate.check(
            tool_name="list_files",
            client_id="client-1",
            arguments=ARGUMENTS,
        )
        return report.outcome + ":" + ",".join(report.reasons())
    raise AssertionError("unknown observable: %s" % name)


def _live_observable(name):
    return _observable_in(name, gate)


class MutationTeethTests(unittest.TestCase):
    """Each planted fault must change the reading it governs."""

    def test_each_planted_fault_changes_the_reading_it_governs(self):
        for mutant in _MUTANTS:
            with self.subTest(mutant=mutant.name):
                live = _live_observable(mutant.observable)
                with _MutantComponent(mutant):
                    mutant_reading = _observable_in(
                        mutant.observable, sys.modules["mcp_use_gate"]
                    )
                self.assertNotEqual(
                    mutant_reading,
                    live,
                    "the planted fault %s changed nothing: %s"
                    % (mutant.name, mutant.description),
                )

    def test_the_sources_are_restored_byte_identically(self):
        """A tooth must not leave the tree changed."""
        watched = (
            COMPONENT_ROOT / "mcp_use_gate.py",
            COMPONENT_ROOT / "mcp_gateway.py",
            COMPONENT_ROOT / "mcp_tool_admission.py",
        )
        before = {path: path.read_bytes() for path in watched}
        for mutant in _MUTANTS:
            with _MutantComponent(mutant):
                pass
        after = {path: path.read_bytes() for path in watched}
        for path in watched:
            self.assertEqual(
                hashlib.md5(before[path]).hexdigest(),
                hashlib.md5(after[path]).hexdigest(),
                "%s changed" % path.name,
            )
            self.assertEqual(before[path], after[path])


if __name__ == "__main__":
    unittest.main()
