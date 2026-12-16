"""MCP use-time gate: re-verification, poisoning, argument-bound authorization, interface drift.

Why this module, and why here
------------------------------
The previous MCP slices built the identity layer (``mcp_gateway``) and the
time axis (``mcp_tool_admission``).  This module answers the four questions
the next MCP/tool-gate cluster names, and the tree's measurement of each
one is what set its shape.

What the tree already has, measured
-----------------------------------
* **Admission re-verification at use time** is already there: ``verify()``
  re-checks the four drift axes, the three-state schema verdict, the
  identity digest, the withheld state, the advertisement and the
  authorization at every call.  What it does **not** compare is the tool's
  **capability set**: ``grep -n 'capabilit' mcp_tool_admission.py`` returns
  nothing.  A server that keeps every digest and **adds a capability** --
  becomes able to write where it could only read -- moves no axis, because
  there is no axis for it.
* **Update poisoning**: a description change and a schema change are
  detected, but a description is **prose**, and a poisoning update need not
  touch the prose.  The claim "this tool may now write" is not expressible:
  ``ToolInstall`` has ``read_only: bool`` and ``mutating_parameters``, and
  both are **overwritten in place** by ``install()``, so a widening update
  and a narrowing update are the same field with a different value.
* **Execution-point authorization**: the check is at the execution point,
  but the authorizer's signature is ``(client_id, tool_name)``.  **The
  arguments are not passed.**  Nothing in the module records the arguments
  at approval time either: ``approve()`` writes ``self._approvals[canonical]
  = check.model_digest`` and ``_approvals`` is **never read** -- two lines
  mention it, the declaration and the write.  An approval that binds
  nothing.
* **Interface drift**: the four axes compare whole-artefact digests.  The
  schema is one digest and the response is one digest, so there is no way
  to say *which* part of the interface moved, and no way to tell a
  parameter that became optional from one that was added.

The one idea
------------
The things that must not change are **claims that are re-derived and
compared**, not fields that are overwritten in place.

There are two of them:

* the **admission claim** -- what the install says about the tool: its
  identity, its capability set, its scope, its side-effect profile, its
  trust-relevant fields, and its **decomposed** interface;
* the **use-time claim** -- what the caller says *now*: the client, the
  tool, the arguments, and the approved argument digest.

Both are decomposed records, and the comparison is **per field**, so a
reader is told *which* field moved.  A capability set is compared as a set,
a scope as a set of normalised paths, a side-effect profile as a record.
An interface is compared as three sub-records -- **params**, **return
shape**, **error modes** -- so a parameter that became optional is
distinguishable from a parameter that was added.

The rules inside
----------------
**Monotone on the dangerous direction.**  A use-time claim may not contain
anything the pinned claim does not.  A capability that was *removed* is a
narrowing, which is safe; refusing it would be noise, and a gate that
refuses safe traffic gets switched off.  A capability that was *added* is
the poisoning.  This is the same rule the compression slice used for trust
labels: a pass may lower, never raise.

**A benign description edit passes.**  The description is already an axis.
The poisoning check compares the **structured** fields -- scope, effects,
trust -- and not the prose, so a rewording that grants nothing stays
silent.  Two mechanisms, two names, and the benign control passes.

**The approval binds the arguments.**  An approval records the digest of
the arguments the caller intended to send.  At call time the actual
arguments are compared with the approved ones, and a substitution after
approval is refused by name.

**Unverifiable is not a pass.**  An authorizer that cannot settle the
argument-aware question **abstains**; it does not pass.  And a call with no
approval, where approval is required, is refused by name.

The two remainders this slice adds
----------------------------------
The first slice of this module left four boundaries open by name, and two
of them were **silent**.  A silent gap is worse than an open one: an open
one is a thing a reader is told about, and a silent one is a thing a
reader is not.

**R-AUTH-FORM -- the authorizer's form was visible to nobody.**  The gate
measures whether the authorizer takes the arguments, and it *calls* the
right form -- but the report said nothing about **which question it had
asked**, so a two-argument authorizer's tool-level answer was presented as
if it had covered the arguments.  And the gate could not tell that the
caller had wanted an argument-aware authorizer, because nothing said so.
Now the report names the form it asked (``authorization``), and a caller
that **declares** it needs an argument-aware authorizer
(``require_argument_aware_authorizer=True``) gets a named abstention when
the one it supplied is not one.

**R-INTERFACE-PARTIAL -- the decomposed interface read three keywords of
a JSON Schema.**  It read the declared ``type``, the ``required`` list and
the response's ``properties``.  Everything else was invisible: a schema
that **widened an ``enum``**, or that **flipped ``additionalProperties``
to ``true``** and so began accepting undeclared parameters, moved **no
decomposed field at all**, and the interface check saw nothing.  Now the
reading is **total over the constraint-bearing keywords**: every keyword
that is not a pure annotation is recorded with its canonical content and
compared exactly, so a change anywhere in the declaration is a change in
the interface -- and a change in one parameter's ``enum`` is named as
*that parameter's* ``enum``.

The one thing content comparison cannot settle is an **indirection**: a
``$ref`` names a document the reader does not have, and that document can
change without the declaration changing.  A declaration that carries one
is read as **unknown**, not as "equal".

What this module does not do
-----------------------------
It does not wire itself into a live dispatch path.  It does not decide
authorization -- the authorizer is the caller's and the module asks it.  It
does not infer a tool's capabilities from its description: the claims are
**supplied**, and the module checks that the thing now doing the work may
still do only that.  It does not change the previous slice's axis checks,
the three-state schema verdict, the withholding, the approval-view
comparison or the migration machinery.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from mcp_gateway import ADMIT, ABSTAIN, DENY, digest_effect

# --------------------------------------------------------------------------
# The named refusals
# --------------------------------------------------------------------------

#: The tool at use time is not the tool that was admitted.  This is its
#: own name and not a widening: a different identity is not a wider one,
#: and a reader told "the tool may now do more" when the truth is "the
#: tool is not the one you admitted" has been told the wrong thing.
USE_IDENTITY_CHANGED = "mcp-use-identity-changed"

#: The tool may now do something the admission claim did not let it do.
#: The capability set at use time is a strict superset of the pinned set.
USE_CAPABILITY_WIDENED = "mcp-use-capability-widened"

#: The tool may now reach a resource the admission claim did not let it
#: reach.  The scope at use time is a strict superset of the pinned scope.
USE_SCOPE_WIDENED = "mcp-use-scope-widened"

#: The tool's side-effect profile changed between the admission claim and
#: the use-time claim: it writes where it did not, or it mutates where it
#: did not.
USE_EFFECTS_CHANGED = "mcp-use-effects-changed"

#: An update gave the tool a capability it did not have.
UPDATE_CAPABILITY_WIDENED = "mcp-update-capability-widened"

#: An update widened the tool's scope.
UPDATE_SCOPE_WIDENED = "mcp-update-scope-widened"

#: An update gave the tool side effects it did not have.
UPDATE_EFFECTS_ADDED = "mcp-update-effects-added"

#: An update changed a trust-relevant field: where the tool came from, or
#: the trust label of its output.
UPDATE_TRUST_CHANGED = "mcp-update-trust-changed"

#: The caller is not authorized to make **this call** -- the authorizer
#: answered for these arguments and said no.
ARGUMENTS_NOT_AUTHORIZED = "mcp-arguments-not-authorized"

#: The arguments at the call are not the arguments that were approved.
ARGUMENTS_SUBSTITUTED = "mcp-arguments-substituted"

#: The call was never approved, and approval was required for this tool.
CALL_NOT_APPROVED = "mcp-call-not-approved"

#: The parameter set of the interface moved.
INTERFACE_PARAMS_DRIFTED = "mcp-interface-params-drifted"

#: The return shape of the interface moved.
INTERFACE_RETURN_DRIFTED = "mcp-interface-return-drifted"

#: The error modes of the interface moved.
INTERFACE_ERRORS_DRIFTED = "mcp-interface-errors-drifted"

#: A constraint-bearing keyword of the declaration changed its content,
#: was added, or was removed.  This is its own name because a
#: constraint at the top of the declaration -- an ``enum`` on the whole
#: tool, an ``additionalProperties`` on the whole object -- belongs to
#: neither the parameter record nor the return shape, and reporting it
#: under either would tell the reader it moved in a place it did not.
INTERFACE_CONSTRAINTS_DRIFTED = "mcp-interface-constraints-drifted"

# --------------------------------------------------------------------------
# The abstentions
# --------------------------------------------------------------------------
#
# An abstention is NOT a refusal: the gate could not settle the question,
# and it says so.  The three of them are the three ways a question can be
# unanswerable here, and they are kept apart because they are repaired in
# three different ways.

#: The authorizer was asked and answered "I cannot tell".  This is the
#: previous slice's abstention, and it stays: a gate with **no**
#: authorizer asks no question and does not abstain, because an
#: abstention that is always on is not a finding.
AUTHORIZATION_UNKNOWN = "mcp-authorization-unknown"

#: The declared interface could not be **read**, so it could not be
#: compared.  A declaration that carries a reference the reader cannot
#: follow -- an external document, a dangling pointer, a cycle -- names
#: content this module does not have, and the content behind it can move
#: without the declaration moving.  Reading that as "equal" would be the
#: silent gap this slice exists to close.
INTERFACE_UNREADABLE = "mcp-interface-unreadable"

#: The caller declared that this call must be authorized **on its
#: arguments**, and the authorizer it supplied cannot weigh arguments at
#: all.  The answer the authorizer gave was about the tool, so the
#: argument-aware question was never asked; the call's authorization is
#: unsettled, and an unsettled question is not a pass.
AUTHORIZER_NOT_ARGUMENT_AWARE = "mcp-authorizer-not-argument-aware"

#: Every abstention this module can produce, in one place.
USE_GATE_ABSTENTIONS = (
    AUTHORIZATION_UNKNOWN,
    INTERFACE_UNREADABLE,
    AUTHORIZER_NOT_ARGUMENT_AWARE,
)

#: The question the authorizer was asked about the **tool** -- the
#: two-argument form, which does not see the arguments at all.
AUTHORIZATION_FORM_TOOL = "tool"

#: The question the authorizer was asked about the **arguments** -- the
#: three-argument form, which does.
AUTHORIZATION_FORM_ARGUMENTS = "arguments"

#: No authorizer, so no question was asked.
AUTHORIZATION_FORM_NONE = "none"

#: Every refusal this module can produce, in one place, so a caller can
#: enumerate them and a test can assert the set is closed.
USE_GATE_REFUSALS = (
    USE_IDENTITY_CHANGED,
    USE_CAPABILITY_WIDENED,
    USE_SCOPE_WIDENED,
    USE_EFFECTS_CHANGED,
    UPDATE_CAPABILITY_WIDENED,
    UPDATE_SCOPE_WIDENED,
    UPDATE_EFFECTS_ADDED,
    UPDATE_TRUST_CHANGED,
    ARGUMENTS_NOT_AUTHORIZED,
    ARGUMENTS_SUBSTITUTED,
    CALL_NOT_APPROVED,
    INTERFACE_PARAMS_DRIFTED,
    INTERFACE_RETURN_DRIFTED,
    INTERFACE_ERRORS_DRIFTED,
    INTERFACE_CONSTRAINTS_DRIFTED,
)

_MAX_NAME_CHARS = 256
_MAX_ENTRIES = 256
_MAX_SCOPE_CHARS = 1024

# --------------------------------------------------------------------------
# 1. The decomposed interface
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class ParamSpec:
    """One declared parameter, with its type and whether it is required.

    The requiredness is part of the record on purpose.  A parameter that
    becomes **optional** is a *widening*: the tool will now run without a
    value the caller used to have to supply.  A parameter that is *added*
    is a different widening.  Both widen; they are named apart by the
    interface check, which reports the parameter set as a set and the
    requiredness per parameter.
    """

    name: str
    type_name: str = ""
    required: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("parameter name must be a non-empty string")
        if len(self.name) > _MAX_NAME_CHARS:
            raise ValueError("parameter name is too long")
        if not isinstance(self.type_name, str):
            raise ValueError("parameter type must be a string")
        if not isinstance(self.required, bool):
            raise ValueError("parameter required flag must be a boolean")

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "type": self.type_name,
            "required": self.required,
        }


@dataclass(frozen=True)
class ReturnShape:
    """The shape of what the tool returns."""

    fields: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        normalised: list[tuple[str, str]] = []
        for item in self.fields:
            if not isinstance(item, (list, tuple)) or len(item) != 2:
                raise ValueError("a return field must be a (name, type) pair")
            name, type_name = item
            if not isinstance(name, str) or not name:
                raise ValueError("a return field name must be a non-empty string")
            if not isinstance(type_name, str):
                raise ValueError("a return field type must be a string")
            normalised.append((name, type_name))
        object.__setattr__(self, "fields", tuple(sorted(normalised)))

    def names(self) -> frozenset[str]:
        return frozenset(name for name, _type in self.fields)

    def types(self) -> dict[str, str]:
        return dict(self.fields)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": {"fields": [list(item) for item in self.fields]},
        }


@dataclass(frozen=True)
class ErrorModes:
    """The set of error identifiers the tool may raise.

    An error mode that was **removed** is a narrowing of the failure
    surface and is not a poisoning; one that was **added** is a new way
    for the tool to fail, and the interface check reports it.
    """

    modes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        modes: list[str] = []
        for mode in self.modes:
            if not isinstance(mode, str) or not mode:
                raise ValueError("an error mode must be a non-empty string")
            if len(mode) > _MAX_NAME_CHARS:
                raise ValueError("an error mode name is too long")
            modes.append(mode)
        object.__setattr__(self, "modes", tuple(sorted(set(modes))))

    def names(self) -> frozenset[str]:
        return frozenset(self.modes)

    def to_dict(self) -> dict[str, Any]:
        return {"modes": list(self.modes)}


@dataclass(frozen=True)
class InterfaceConstraint:
    """One constraint-bearing keyword, at one location in the declaration.

    The **location** names where in the declaration the keyword lives --
    ``schema``, ``params.depth``, ``returns.files``, ``schema.items`` --
    and the **content** is the keyword's value, canonicalised.  So a
    change to the content is a change to the declared interface, and the
    location says *which* part of it moved.

    The reading is **total over the constraint-bearing keywords**: every
    keyword that is not a pure annotation is recorded, so a schema that
    widens an ``enum`` or opens ``additionalProperties`` moves a
    constraint and is therefore a drift.  A keyword that is only an
    annotation -- a title, a description, an example -- is not a
    constraint, and is not recorded, so a rewording does not move the
    interface.
    """

    location: str
    keyword: str
    content: str = ""

    def __post_init__(self) -> None:
        for field_name in ("location", "keyword", "content"):
            value = getattr(self, field_name)
            if not isinstance(value, str):
                raise ValueError("%s must be a string" % field_name)
        if not self.location:
            raise ValueError("a constraint must have a location")
        if not self.keyword:
            raise ValueError("a constraint must have a keyword")

    def to_dict(self) -> dict[str, Any]:
        return {
            "location": self.location,
            "keyword": self.keyword,
            "content": self.content,
        }


@dataclass(frozen=True)
class ToolInterface:
    """The declared interface of a tool, decomposed.

    Three parts, because the card names three things to detect
    separately: the **parameters**, the **return shape**, and the
    **error modes**.  A single digest of the whole interface could say
    *that* it moved; it could not say *which part* moved, and a reader
    who is told "the interface drifted" cannot tell whether to re-pin the
    parameters or to look at the error handling.

    And two more, because the interface is a **declaration** and a
    declaration is more than three fields:

    * the **constraints** -- every constraint-bearing keyword of the
      declaration, each with the location it was read from.  This is
      what makes the reading of the schema *total* rather than
      partial: a keyword the old reading ignored moved nothing, and now
      it moves a constraint;
    * the **unreadable** locations -- the parts of the declaration this
      module could not follow.  A reference the reader does not have is
      an indirection: the content behind it can move without the
      declaration moving, so it is recorded as **unknown**, never as
      "equal".
    """

    params: tuple[ParamSpec, ...] = ()
    returns: ReturnShape = field(default_factory=ReturnShape)
    errors: ErrorModes = field(default_factory=ErrorModes)
    constraints: tuple[InterfaceConstraint, ...] = ()
    unreadable: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        params: list[ParamSpec] = []
        for spec in self.params:
            if not isinstance(spec, ParamSpec):
                raise ValueError("a parameter spec must be a ParamSpec")
            params.append(spec)
        object.__setattr__(self, "params", tuple(sorted(params, key=lambda s: s.name)))
        if not isinstance(self.returns, ReturnShape):
            raise ValueError("returns must be a ReturnShape")
        if not isinstance(self.errors, ErrorModes):
            raise ValueError("errors must be an ErrorModes")
        constraints: list[InterfaceConstraint] = []
        for constraint in self.constraints:
            if not isinstance(constraint, InterfaceConstraint):
                raise ValueError("a constraint must be an InterfaceConstraint")
            constraints.append(constraint)
        object.__setattr__(
            self,
            "constraints",
            tuple(
                sorted(
                    constraints, key=lambda c: (c.location, c.keyword, c.content)
                )
            ),
        )
        unreadable: list[str] = []
        for location in self.unreadable:
            if not isinstance(location, str) or not location:
                raise ValueError("an unreadable location must be a non-empty string")
            unreadable.append(location)
        object.__setattr__(self, "unreadable", tuple(sorted(set(unreadable))))

    def param_names(self) -> frozenset[str]:
        return frozenset(spec.name for spec in self.params)

    def required_params(self) -> frozenset[str]:
        return frozenset(spec.name for spec in self.params if spec.required)

    def constraint_map(self) -> dict[tuple[str, str], str]:
        """The constraints, keyed by ``(location, keyword)``."""
        return {
            (constraint.location, constraint.keyword): constraint.content
            for constraint in self.constraints
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "params": [spec.to_dict() for spec in self.params],
            "returns": self.returns.to_dict(),
            "errors": self.errors.to_dict(),
            "constraints": [item.to_dict() for item in self.constraints],
            "unreadable": list(self.unreadable),
        }


# --------------------------------------------------------------------------
# 2. The admission claim, and the use-time claim
# --------------------------------------------------------------------------


def _scope_set(value: Any, field_name: str = "scope") -> frozenset[str]:
    """A set of normalised scope entries."""
    if value is None:
        return frozenset()
    if isinstance(value, str):
        entries: Sequence[Any] = (value,)
    elif isinstance(value, (list, tuple, set, frozenset)):
        entries = tuple(value)
    else:
        raise ValueError("%s must be a sequence of strings" % field_name)
    if len(entries) > _MAX_ENTRIES:
        raise ValueError("%s is too large" % field_name)
    out: set[str] = set()
    for entry in entries:
        if not isinstance(entry, str) or not entry:
            raise ValueError("%s entries must be non-empty strings" % field_name)
        if len(entry) > _MAX_SCOPE_CHARS:
            raise ValueError("%s entry is too long" % field_name)
        out.add(entry.strip())
    return frozenset(out)


@dataclass(frozen=True)
class SideEffects:
    """What the tool does that is not read-only.

    A record, not a boolean: a tool that writes is different from a tool
    that mutates a named parameter, and an update that turns one into the
    other is a different finding.
    """

    writes: bool = False
    mutates: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.writes, bool):
            raise ValueError("writes must be a boolean")
        names: list[str] = []
        for name in self.mutates:
            if not isinstance(name, str) or not name:
                raise ValueError("a mutating parameter name must be a string")
            names.append(name)
        object.__setattr__(self, "mutates", tuple(sorted(set(names))))

    def to_dict(self) -> dict[str, Any]:
        return {"writes": self.writes, "mutates": list(self.mutates)}


@dataclass(frozen=True)
class TrustFields:
    """The trust-relevant fields of a tool.

    Two of them, and both are about **where the tool's output comes
    from**, not about what the tool says.  A tool that keeps its name,
    its version, its description and its schema, and starts returning
    content from a different source, has changed something the model
    would have wanted to know about.
    """

    source: str = ""
    trust_label: str = ""

    def __post_init__(self) -> None:
        for field_name in ("source", "trust_label"):
            value = getattr(self, field_name)
            if not isinstance(value, str):
                raise ValueError("%s must be a string" % field_name)
            if len(value) > _MAX_NAME_CHARS:
                raise ValueError("%s is too long" % field_name)

    def to_dict(self) -> dict[str, Any]:
        return {"source": self.source, "trust_label": self.trust_label}


@dataclass(frozen=True)
class AdmissionClaim:
    """What the install says the tool may do.

    This is the **pinned** side of every comparison in this module.  It is
    a record of structured facts, and it is compared **per field** --
    never as one digest -- so a reader is told which field moved.
    """

    tool_name: str
    identity_digest: str = ""
    capabilities: tuple[str, ...] = ()
    scope: tuple[str, ...] = ()
    effects: SideEffects = field(default_factory=SideEffects)
    trust: TrustFields = field(default_factory=TrustFields)
    interface: ToolInterface = field(default_factory=ToolInterface)

    def __post_init__(self) -> None:
        if not isinstance(self.tool_name, str) or not self.tool_name:
            raise ValueError("tool_name must be a non-empty string")
        if not isinstance(self.identity_digest, str):
            raise ValueError("identity_digest must be a string")
        object.__setattr__(
            self, "capabilities", tuple(sorted(set(self.capabilities)))
        )
        object.__setattr__(self, "scope", tuple(sorted(_scope_set(self.scope))))
        if not isinstance(self.effects, SideEffects):
            raise ValueError("effects must be a SideEffects")
        if not isinstance(self.trust, TrustFields):
            raise ValueError("trust must be a TrustFields")
        if not isinstance(self.interface, ToolInterface):
            raise ValueError("interface must be a ToolInterface")

    def capability_names(self) -> frozenset[str]:
        return frozenset(self.capabilities)

    def scope_names(self) -> frozenset[str]:
        return frozenset(self.scope)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "identity_digest": self.identity_digest,
            "capabilities": list(self.capabilities),
            "scope": list(self.scope),
            "effects": self.effects.to_dict(),
            "trust": self.trust.to_dict(),
            "interface": self.interface.to_dict(),
        }


@dataclass(frozen=True)
class UseTimeClaim:
    """What the caller says the tool is, right now.

    The **current** side of every comparison.  A use-time claim that
    contains anything the admission claim did not is a widening.
    """

    tool_name: str
    identity_digest: str = ""
    capabilities: tuple[str, ...] = ()
    scope: tuple[str, ...] = ()
    effects: SideEffects = field(default_factory=SideEffects)
    trust: TrustFields = field(default_factory=TrustFields)
    interface: ToolInterface = field(default_factory=ToolInterface)

    def __post_init__(self) -> None:
        if not isinstance(self.tool_name, str) or not self.tool_name:
            raise ValueError("tool_name must be a non-empty string")
        if not isinstance(self.identity_digest, str):
            raise ValueError("identity_digest must be a string")
        object.__setattr__(
            self, "capabilities", tuple(sorted(set(self.capabilities)))
        )
        object.__setattr__(self, "scope", tuple(sorted(_scope_set(self.scope))))
        if not isinstance(self.effects, SideEffects):
            raise ValueError("effects must be a SideEffects")
        if not isinstance(self.trust, TrustFields):
            raise ValueError("trust must be a TrustFields")
        if not isinstance(self.interface, ToolInterface):
            raise ValueError("interface must be a ToolInterface")

    def capability_names(self) -> frozenset[str]:
        return frozenset(self.capabilities)

    def scope_names(self) -> frozenset[str]:
        return frozenset(self.scope)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "identity_digest": self.identity_digest,
            "capabilities": list(self.capabilities),
            "scope": list(self.scope),
            "effects": self.effects.to_dict(),
            "trust": self.trust.to_dict(),
            "interface": self.interface.to_dict(),
        }


# --------------------------------------------------------------------------
# 3. The argument digest, and the approval
# --------------------------------------------------------------------------


def digest_arguments(arguments: Mapping[str, Any]) -> str:
    """The digest of a call's arguments, canonicalised.

    Canonicalised, so two equal argument sets digest equally regardless
    of key order -- but **exactly**: a value that differs is a different
    digest.  There is no tolerance here, because an argument is what the
    approval was given.
    """
    if not isinstance(arguments, Mapping):
        raise ValueError("arguments must be a mapping")
    try:
        canonical = json.dumps(
            _plain(arguments), ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise ValueError("arguments are not canonical JSON") from error
    return digest_effect(canonical.decode("utf-8"))


def _plain(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


@dataclass(frozen=True)
class Approval:
    """One approval, and what it binds.

    It binds the **arguments**, not only the tool.  An approval that
    binds only the tool binds a name, and a name does not say what the
    caller asked for -- so a substituted argument set would sail through
    an approval that was granted for a different one.
    """

    tool_name: str
    argument_digest: str
    model_digest: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.tool_name, str) or not self.tool_name:
            raise ValueError("tool_name must be a non-empty string")
        if not isinstance(self.argument_digest, str) or not self.argument_digest:
            raise ValueError("argument_digest must be a non-empty string")
        if not isinstance(self.model_digest, str):
            raise ValueError("model_digest must be a string")

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "argument_digest": self.argument_digest,
            "model_digest": self.model_digest,
        }


# --------------------------------------------------------------------------
# 4. The findings
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class GateFinding:
    """One named finding."""

    reason: str
    field: str
    tool_name: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "reason": self.reason,
            "field": self.field,
            "tool_name": self.tool_name,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class GateReport:
    """The result of one gate run.

    The **authorization form** is part of the result, and it is not
    decoration: it says **which question the authorizer was asked**.

    * ``arguments`` -- the authorizer took the arguments, so it was
      asked about *this call*;
    * ``tool`` -- the authorizer did not, so it was asked about the
      tool, and its answer does not cover the arguments;
    * ``none`` -- there was no authorizer, so no question was asked.

    A reader told "the caller is authorized" cannot tell which of the
    three happened, and the difference is the whole of the
    argument-bound guarantee.
    """

    outcome: str
    findings: tuple[GateFinding, ...] = ()
    tool_name: str = ""
    authorization_form: str = AUTHORIZATION_FORM_NONE

    @property
    def ok(self) -> bool:
        return self.outcome == ADMIT

    @property
    def denied(self) -> bool:
        return self.outcome == DENY

    @property
    def abstained(self) -> bool:
        return self.outcome == ABSTAIN

    @property
    def argument_aware(self) -> bool:
        """Whether the authorizer was asked about the arguments."""
        return self.authorization_form == AUTHORIZATION_FORM_ARGUMENTS

    def has(self, reason: str) -> bool:
        return any(finding.reason == reason for finding in self.findings)

    def reasons(self) -> tuple[str, ...]:
        return tuple(finding.reason for finding in self.findings)

    def named(self) -> tuple[str, ...]:
        """The fields the findings name, in order."""
        return tuple(finding.field for finding in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "tool_name": self.tool_name,
            "authorization_form": self.authorization_form,
            "findings": [finding.to_dict() for finding in self.findings],
        }


# --------------------------------------------------------------------------
# 5. The four checks
# --------------------------------------------------------------------------


def _added(pinned: frozenset[str], current: frozenset[str]) -> tuple[str, ...]:
    """The entries in ``current`` that ``pinned`` does not have.

    The dangerous direction only.  An entry that was **removed** is a
    narrowing and is not reported: a gate that refuses safe traffic gets
    switched off, and a narrowing is safe.
    """
    return tuple(sorted(current - pinned))


def check_use_time_claim(
    pinned: AdmissionClaim, current: UseTimeClaim
) -> tuple[GateFinding, ...]:
    """(a) The tool at use time may still do only what it was admitted to do.

    Three comparisons, each on its own field, so a reader is told which
    one moved:

    * the **capability set** -- a capability that was added is
      ``mcp-use-capability-widened``;
    * the **scope** -- a scope entry that was added is
      ``mcp-use-scope-widened``;
    * the **side-effect profile** -- writes that appeared, or a mutating
      parameter that was not mutating before, is
      ``mcp-use-effects-changed``.

    The identity digest is compared too, but it is reported as its own
    finding on the *identity* field rather than as a widening: a
    different identity is not a wider one.
    """
    findings: list[GateFinding] = []
    tool_name = pinned.tool_name

    if pinned.identity_digest and current.identity_digest:
        if pinned.identity_digest != current.identity_digest:
            findings.append(
                GateFinding(
                    USE_IDENTITY_CHANGED,
                    "identity",
                    tool_name,
                    "the tool at use time is not the tool that was admitted",
                )
            )

    widened = _added(pinned.capability_names(), current.capability_names())
    if widened:
        findings.append(
            GateFinding(
                USE_CAPABILITY_WIDENED,
                "capabilities",
                tool_name,
                "the tool may now do %s" % ", ".join(widened),
            )
        )

    scope_added = _added(pinned.scope_names(), current.scope_names())
    if scope_added:
        findings.append(
            GateFinding(
                USE_SCOPE_WIDENED,
                "scope",
                tool_name,
                "the tool may now reach %s" % ", ".join(scope_added),
            )
        )

    if _effects_widened(pinned.effects, current.effects):
        findings.append(
            GateFinding(
                USE_EFFECTS_CHANGED,
                "effects",
                tool_name,
                "the tool's side effects changed",
            )
        )

    return tuple(findings)


def _effects_widened(pinned: SideEffects, current: SideEffects) -> bool:
    """Whether the current side-effect profile is wider than the pinned one.

    Three widenings, and they are checked in this order:

    * the tool **writes** where it did not;
    * a parameter **mutates** that did not mutate before;
    * a parameter stops mutating -- which is a **narrowing** and is NOT
      a widening.
    """
    if current.writes and not pinned.writes:
        return True
    if _added(frozenset(pinned.mutates), frozenset(current.mutates)):
        return True
    return False


def check_update(
    pinned: AdmissionClaim, updated: AdmissionClaim
) -> tuple[GateFinding, ...]:
    """(b) An update that grants more is refused.

    An update is a **new claim** presented for a tool that is already
    installed.  Four of the card's named shapes are checked here:

    * the update **gains a capability** -- ``mcp-update-capability-widened``;
    * the update **widens the scope** -- ``mcp-update-scope-widened``;
    * the update **adds side effects** -- ``mcp-update-effects-added``;
    * the update **changes a trust-relevant field** -- the source it
      draws from, or the trust label of its output --
      ``mcp-update-trust-changed``.

    What an update does **not** do here is touch the description.  A
    benign description edit is prose, and this check compares the
    structured fields, so a rewording that grants nothing produces no
    finding from this check at all.  (The previous slice's
    ``mcp-drift-description`` axis is what sees a description that
    actually moved.)
    """
    findings: list[GateFinding] = []
    tool_name = pinned.tool_name

    capability_added = _added(
        pinned.capability_names(), updated.capability_names()
    )
    if capability_added:
        findings.append(
            GateFinding(
                UPDATE_CAPABILITY_WIDENED,
                "capabilities",
                tool_name,
                "the update grants %s" % ", ".join(capability_added),
            )
        )

    scope_added = _added(pinned.scope_names(), updated.scope_names())
    if scope_added:
        findings.append(
            GateFinding(
                UPDATE_SCOPE_WIDENED,
                "scope",
                tool_name,
                "the update reaches %s" % ", ".join(scope_added),
            )
        )

    if _effects_widened(pinned.effects, updated.effects):
        findings.append(
            GateFinding(
                UPDATE_EFFECTS_ADDED,
                "effects",
                tool_name,
                "the update gives the tool side effects it did not have",
            )
        )

    if pinned.trust != updated.trust:
        findings.append(
            GateFinding(
                UPDATE_TRUST_CHANGED,
                "trust",
                tool_name,
                "the update changed a trust-relevant field",
            )
        )

    return tuple(findings)


def check_interface(
    pinned: ToolInterface, current: ToolInterface
) -> tuple[GateFinding, ...]:
    """(d) The declared interface and the actual interface, part by part.

    Three sub-records, and each is compared on its own:

    * the **parameters** -- a parameter that was added, removed, had its
      type changed, or became optional is
      ``mcp-interface-params-drifted``;
    * the **return shape** -- a field that was added, removed, or had its
      type changed is ``mcp-interface-return-drifted``;
    * the **error modes** -- a mode that was added or removed is
      ``mcp-interface-errors-drifted``.

    And two more, because a declaration is more than three fields:

    * the **constraints** -- a constraint-bearing keyword that changed
      its content, was added, or was removed is
      ``mcp-interface-params-drifted`` when it lives under a parameter
      and ``mcp-interface-return-drifted`` when it lives under the
      return shape.  A constraint at the top of the declaration is
      reported under the field it moved in, so a reader is told where;
    * the **unreadable** locations -- a declaration that this module
      could not follow **abstains** with ``mcp-interface-unreadable``.
      An indirection is not an equality: the content behind a reference
      can move without the declaration moving, and reading that as
      "equal" would be the silent gap this slice exists to close.

    The parameter check is **one-directional in the sense that matters**:
    a parameter that became *optional* is a widening and is reported, and
    a parameter that was *removed* is a narrowing -- but a removed
    parameter is still a change to the declared interface, and a caller
    that wrote against it is broken.  So both directions are reported
    here; the *poisoning* check (``check_update``) is the one that is
    one-directional.
    """
    findings: list[GateFinding] = []

    if _params_moved(pinned, current):
        findings.append(
            GateFinding(
                INTERFACE_PARAMS_DRIFTED,
                "params",
                "",
                "the declared parameters moved",
            )
        )

    if _return_moved(pinned.returns, current.returns):
        findings.append(
            GateFinding(
                INTERFACE_RETURN_DRIFTED,
                "returns",
                "",
                "the declared return shape moved",
            )
        )

    if pinned.errors.names() != current.errors.names():
        findings.append(
            GateFinding(
                INTERFACE_ERRORS_DRIFTED,
                "errors",
                "",
                "the declared error modes moved",
            )
        )

    # The constraints.  A constraint that changed is a drift, and it is
    # reported under the field it lives in: a constraint under a
    # parameter is a parameter drift, one under the return shape is a
    # return drift, and one at the top of the declaration is a
    # declaration drift of its own.
    for field, reason, detail in _constraints_moved(pinned, current):
        findings.append(GateFinding(reason, field, "", detail))

    # The unreadable locations.  An abstention, because the question
    # cannot be answered: the content behind the reference is not in
    # the declaration this module was given.
    unreadable = _unreadable_moved(pinned, current)
    if unreadable:
        findings.append(
            GateFinding(
                INTERFACE_UNREADABLE,
                "interface",
                "",
                "the declared interface could not be read at %s"
                % ", ".join(unreadable),
            )
        )

    return tuple(findings)


def _constraints_moved(
    pinned: ToolInterface, current: ToolInterface
) -> tuple[tuple[str, str, str], ...]:
    """The constraints that moved, each with the field it lives in.

    A constraint is identified by its ``(location, keyword)``, so a
    constraint that changed its **content** is the same constraint with
    a different value -- which is a change, and is reported.  A
    constraint that was added and one that was removed are both changes
    to the declaration.
    """
    pinned_map = pinned.constraint_map()
    current_map = current.constraint_map()
    moved: list[tuple[str, str, str]] = []
    for key in sorted(set(pinned_map) | set(current_map)):
        location, keyword = key
        before = pinned_map.get(key)
        after = current_map.get(key)
        if before == after:
            continue
        field, reason = _constraint_field(location)
        if before is None:
            detail = "the declaration added %s at %s" % (keyword, location)
        elif after is None:
            detail = "the declaration dropped %s at %s" % (keyword, location)
        else:
            detail = "the declaration changed %s at %s" % (keyword, location)
        moved.append((field, reason, detail))
    return tuple(moved)


def _constraint_field(location: str) -> tuple[str, str]:
    """Which named field a constraint's location belongs to.

    A constraint under a **parameter** is a parameter drift; one under
    the **return shape** is a return drift; one at the top of the
    declaration is a declaration drift, and it gets its own field name
    so it is not mistaken for either.
    """
    if ".params." in location:
        return "params", INTERFACE_PARAMS_DRIFTED
    if location.startswith("returns.") or ".returns." in location:
        return "returns", INTERFACE_RETURN_DRIFTED
    return "constraints", INTERFACE_CONSTRAINTS_DRIFTED


def _unreadable_moved(
    pinned: ToolInterface, current: ToolInterface
) -> tuple[str, ...]:
    """The locations that became unreadable, or that always were.

    A location that is unreadable on **either** side makes the
    comparison unsettled: the content behind it could have moved
    without the declaration moving.  So the whole location is
    reported, whether it was unreadable before, is unreadable now, or
    both.
    """
    return tuple(
        sorted(set(pinned.unreadable) | set(current.unreadable))
    )


def _params_moved(pinned: ToolInterface, current: ToolInterface) -> bool:
    """Whether the parameter declarations moved.

    Compared as a set of ``(name, type, required)`` triples, so a
    parameter that became optional is a different declaration and not
    the same one with a different value.
    """
    pinned_specs = {
        (spec.name, spec.type_name, spec.required) for spec in pinned.params
    }
    current_specs = {
        (spec.name, spec.type_name, spec.required) for spec in current.params
    }
    return pinned_specs != current_specs


def _return_moved(pinned: ReturnShape, current: ReturnShape) -> bool:
    """Whether the return shape moved.

    Compared as a set of ``(name, type)`` pairs, so a field whose type
    changed is a different declaration.
    """
    return set(pinned.fields) != set(current.fields)


# --------------------------------------------------------------------------
# 6. The gate
# --------------------------------------------------------------------------


# --------------------------------------------------------------------------
# 7. The bridges to the existing admission records
# --------------------------------------------------------------------------


def interface_from_schema(
    schema: Mapping[str, Any],
    *,
    response: Mapping[str, Any] | None = None,
    errors: Sequence[str] = (),
) -> ToolInterface:
    """Decompose a declared schema (and response) into an interface.

    The tree already stores a tool's schema and its response shape, and
    it stores them as **whole digests** -- so a change to either is
    caught, but nothing can say *which part* moved.  This function reads
    the same fields and decomposes them, so the interface check can
    name the part.

    The reading is **total over the constraint-bearing keywords**, and
    says so:

    * a parameter's type is the schema's declared ``type``, rendered as a
      string; a parameter with no declared type has the empty type, which
      compares equal to any other untyped parameter;
    * a parameter is **required** when the schema lists it;
    * the return shape is the response's ``properties``, each with its
      declared type;
    * every **constraint-bearing keyword** of the declaration is also
      recorded, with the location it was read from -- so an ``enum`` that
      widens, or an ``additionalProperties`` that opens, moves a
      constraint and is therefore a drift.  A keyword that is only an
      **annotation** -- a title, a description, an example -- is not a
      constraint, and is not recorded, so a rewording does not move the
      interface;
    * a part of the declaration this module **cannot follow** -- a
      reference to a document it does not have -- is recorded as
      **unreadable**, never as "equal".  The content behind a reference
      can move without the declaration moving;
    * the **error modes** are not in the schema at all, so they are
      supplied by the caller.  A schema cannot say how a tool fails.
    """
    if not isinstance(schema, Mapping):
        raise ValueError("schema must be a mapping")
    properties = schema.get("properties")
    properties = properties if isinstance(properties, Mapping) else {}
    required = schema.get("required")
    required = required if isinstance(required, (list, tuple)) else ()
    required_names = {str(name) for name in required}
    params = []
    for name in sorted(properties):
        specification = properties[name]
        type_name = ""
        if isinstance(specification, Mapping):
            declared = specification.get("type")
            if isinstance(declared, str):
                type_name = declared
            elif isinstance(declared, (list, tuple)) and declared:
                type_name = ",".join(str(item) for item in declared)
        params.append(
            ParamSpec(name=str(name), type_name=type_name, required=str(name) in required_names)
        )
    returns = ReturnShape()
    if response is not None:
        if not isinstance(response, Mapping):
            raise ValueError("response must be a mapping")
        fields = []
        response_properties = response.get("properties")
        response_properties = (
            response_properties if isinstance(response_properties, Mapping) else {}
        )
        for name in sorted(response_properties):
            specification = response_properties[name]
            type_name = ""
            if isinstance(specification, Mapping):
                declared = specification.get("type")
                if isinstance(declared, str):
                    type_name = declared
                elif isinstance(declared, (list, tuple)) and declared:
                    type_name = ",".join(str(item) for item in declared)
            fields.append((str(name), type_name))
        returns = ReturnShape(tuple(fields))
    constraints, unreadable = _read_interface_constraints(schema, response)
    return ToolInterface(
        params=tuple(params),
        returns=returns,
        errors=ErrorModes(tuple(errors)),
        constraints=constraints,
        unreadable=unreadable,
    )


# --------------------------------------------------------------------------
# 5b. Reading the declaration's constraints
# --------------------------------------------------------------------------
#
# The reading is **total over the constraint-bearing keywords**: a keyword
# that constrains what a value may be is recorded, and a keyword that
# only annotates is not.  The list below is the JSON Schema vocabulary
# split in two.  A keyword that is in NEITHER list is recorded as a
# constraint, because a gate that misses a widening is worse than a gate
# that reports a vendor annotation -- and the annotation keywords that
# actually appear in the tree are named here.


#: Keywords that only **annotate**.  They say something *about* the
#: declaration; they do not constrain what a value may be, and they do
#: not change what the tool does.  A rewording of any of them moves
#: nothing, and must not move the interface.
#:
#: The line is drawn at "can a change here change what the tool
#: accepts, or what it does?".  A ``default`` can -- it supplies the
#: value the tool uses when the caller omits one -- so it is a
#: constraint.  A ``readOnly`` can -- it changes what the server
#: accepts -- so it is a constraint.  A ``title`` cannot, so it is an
#: annotation.
_ANNOTATION_KEYWORDS = frozenset(
    {
        "$comment",
        "$id",
        "$schema",
        "$anchor",
        "$dynamicAnchor",
        "$vocabulary",
        "title",
        "description",
        "examples",
        "deprecated",
    }
)

#: Keywords whose value is a **map of subschemas**.
_SUBSCHEMA_MAP_KEYWORDS = frozenset(
    {"properties", "patternProperties", "dependentSchemas", "$defs", "definitions"}
)

#: Keywords whose value is a **list of subschemas**.
_SUBSCHEMA_LIST_KEYWORDS = frozenset({"allOf", "anyOf", "oneOf", "prefixItems"})

#: Keywords whose value is **one subschema** (or, for ``items``, a list
#: of them under the older drafts).
_SUBSCHEMA_KEYWORDS = frozenset(
    {
        "items",
        "additionalProperties",
        "unevaluatedProperties",
        "unevaluatedItems",
        "contains",
        "not",
        "if",
        "then",
        "else",
        "propertyNames",
        "contentSchema",
    }
)

#: Keywords that point at **another document**.  The reader does not
#: have that document, and the content behind it can move without this
#: declaration moving -- so the location is recorded as unreadable.
_REFERENCE_KEYWORDS = ("$ref", "$dynamicRef")

#: Keywords whose value is a set, and whose order carries no meaning.
_ORDER_INSENSITIVE_KEYWORDS = frozenset({"enum", "required", "type"})

_MAX_SCHEMA_DEPTH = 16


def _read_interface_constraints(
    schema: Mapping[str, Any], response: Mapping[str, Any] | None
) -> tuple[tuple[InterfaceConstraint, ...], tuple[str, ...]]:
    """Read every constraint-bearing keyword of a declaration.

    Returns the constraints and the locations that could **not** be
    read.  The unreadable set is never empty because of a keyword this
    module does not know: it is empty because the declaration is
    **followable**.  A declaration that names a document the reader does
    not have is not followable, and is reported as such.
    """
    constraints: list[InterfaceConstraint] = []
    unreadable: set[str] = set()
    _read_node(
        schema,
        "schema",
        constraints,
        unreadable,
        root_prefix="schema.params",
        skip_keywords=frozenset({"required"}),
    )
    if response is not None:
        _read_node(
            response,
            "returns",
            constraints,
            unreadable,
            root_prefix="returns.fields",
            skip_keywords=frozenset(),
        )
    return tuple(constraints), tuple(sorted(unreadable))

def _read_node(
    node: Any,
    location: str,
    constraints: list[InterfaceConstraint],
    unreadable: set[str],
    *,
    root_prefix: str | None = None,
    skip_keywords: frozenset[str] = frozenset(),
    depth: int = 0,
) -> None:
    """Read one node of the declaration, and everything under it.

    ``skip_keywords`` are the keywords the **decomposed sub-records**
    already carry -- a parameter's ``type`` is in the parameter record,
    the schema's ``required`` list is in the parameter records' required
    flags -- so recording them again would report one change twice.

    ``root_prefix`` is the location prefix of this node's **root**
    ``properties`` map, whose children are the parameters (or the
    return fields).  Their ``type`` is carried by the parameter and
    field records, so it is skipped; their other keywords are
    constraints, located under that prefix.  A ``properties`` map
    *nested* deeper -- the properties of an object-valued parameter --
    has no such record, so its children's ``type`` IS a constraint.
    """
    if depth > _MAX_SCHEMA_DEPTH:
        unreadable.add(location)
        return
    if not isinstance(node, Mapping):
        unreadable.add(location)
        return
    for keyword in _REFERENCE_KEYWORDS:
        if keyword in node:
            # An indirection: the content behind the reference is not in
            # this declaration, and can move without the declaration
            # moving.  The location is unreadable, not equal.
            unreadable.add(location)
    for keyword in sorted(node):
        if keyword in skip_keywords:
            continue
        if keyword in _ANNOTATION_KEYWORDS:
            continue
        value = node[keyword]
        if keyword in _SUBSCHEMA_MAP_KEYWORDS:
            _read_subschema_map(
                keyword,
                value,
                location,
                constraints,
                unreadable,
                root_prefix if keyword == "properties" else None,
                depth,
            )
            continue
        if keyword in _SUBSCHEMA_LIST_KEYWORDS:
            _read_subschema_list(
                keyword, value, location, constraints, unreadable, depth
            )
            continue
        if keyword in _SUBSCHEMA_KEYWORDS:
            if isinstance(value, Mapping):
                _read_node(
                    value,
                    "%s.%s" % (location, keyword),
                    constraints,
                    unreadable,
                    depth=depth + 1,
                )
                continue
            if keyword == "items" and isinstance(value, (list, tuple)):
                for index, item in enumerate(value):
                    _read_node(
                        item,
                        "%s.items[%d]" % (location, index),
                        constraints,
                        unreadable,
                        depth=depth + 1,
                    )
                continue
        _record_constraint(keyword, value, location, constraints, unreadable)


def _read_subschema_map(
    keyword: str,
    value: Any,
    location: str,
    constraints: list[InterfaceConstraint],
    unreadable: set[str],
    root_prefix: str | None,
    depth: int,
) -> None:
    """Read a keyword whose value is a map of subschemas."""
    if not isinstance(value, Mapping):
        unreadable.add("%s.%s" % (location, keyword))
        return
    for name in sorted(value):
        # The **root** ``properties`` of the schema are the ones the
        # parameter sub-record already carries, so they are located by
        # their parameter name (``schema.params.depth``) and not by
        # their position in the document -- and their ``type`` is
        # skipped, because the parameter record carries it.
        if root_prefix is not None:
            child_location = "%s.%s" % (root_prefix, name)
        else:
            child_location = "%s.%s.%s" % (location, keyword, name)
        _read_node(
            value[name],
            child_location,
            constraints,
            unreadable,
            skip_keywords=frozenset({"type"}) if root_prefix is not None else frozenset(),
            depth=depth + 1,
        )


def _read_subschema_list(
    keyword: str,
    value: Any,
    location: str,
    constraints: list[InterfaceConstraint],
    unreadable: set[str],
    depth: int,
) -> None:
    """Read a keyword whose value is a list of subschemas."""
    if not isinstance(value, (list, tuple)):
        unreadable.add("%s.%s" % (location, keyword))
        return
    for index, item in enumerate(value):
        _read_node(
            item,
            "%s.%s[%d]" % (location, keyword, index),
            constraints,
            unreadable,
            depth=depth + 1,
        )


def _record_constraint(
    keyword: str,
    value: Any,
    location: str,
    constraints: list[InterfaceConstraint],
    unreadable: set[str],
) -> None:
    """Record one constraint-bearing keyword, or mark it unreadable."""
    try:
        content = _canonical_constraint(keyword, value)
    except (TypeError, ValueError):
        # A value this module cannot canonicalise is a value it cannot
        # compare, and a value it cannot compare is not a value it may
        # call "equal".
        unreadable.add("%s.%s" % (location, keyword))
        return
    constraints.append(
        InterfaceConstraint(
            location=location, keyword=keyword, content=content
        )
    )


def _canonical_constraint(keyword: str, value: Any) -> str:
    """A keyword's value, canonicalised for comparison.

    Canonicalised so that two declarations that say the same thing
    compare equal regardless of key order, and so that a **set** whose
    order carries no meaning -- an ``enum``, a ``required`` list -- is
    compared as a set.  Exactly, otherwise: a value that differs is a
    different constraint.
    """
    plain = _plain(value)
    if keyword in _ORDER_INSENSITIVE_KEYWORDS and isinstance(
        plain, (list, tuple)
    ):
        items = sorted(
            json.dumps(
                item, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            )
            for item in plain
        )
        return json.dumps(items, ensure_ascii=False, separators=(",", ":"))
    if keyword == "dependentRequired" and isinstance(plain, Mapping):
        rendered: dict[str, Any] = {}
        for name in sorted(plain):
            entry = plain[name]
            if isinstance(entry, (list, tuple)):
                rendered[str(name)] = sorted(str(item) for item in entry)
            else:
                rendered[str(name)] = entry
        return json.dumps(
            rendered, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
    return json.dumps(
        plain, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )


def claim_from_install(
    record: Any,
    *,
    capabilities: Sequence[str] = (),
    scope: Sequence[str] = (),
    trust: TrustFields | None = None,
) -> AdmissionClaim:
    """Build the pinned claim from an installed tool record.

    The record is the ``ToolInstall`` the previous slice already has.
    What the record does **not** carry -- and what the caller must
    supply -- is the tool's **capability set**, its **scope**, and its
    **trust-relevant fields**: the record has no field for any of them,
    and inventing one from the description would be a guess.  So the
    bridge takes them explicitly, and the claim says what it is.

    The **interface** comes from the record's own schema and response,
    decomposed -- so the interface check works on the tree's real data
    rather than on an invented interface.
    """
    interface = interface_from_schema(
        getattr(record, "schema", {}) or {},
        response=getattr(record, "response", None),
    )
    fingerprint = record.fingerprint()
    return AdmissionClaim(
        tool_name=fingerprint.tool_name,
        identity_digest=fingerprint.identity_digest,
        capabilities=tuple(capabilities),
        scope=tuple(scope),
        effects=SideEffects(
            writes=not bool(getattr(record, "read_only", False)),
            mutates=tuple(getattr(record, "mutating_parameters", ()) or ()),
        ),
        trust=trust if trust is not None else TrustFields(),
        interface=interface,
    )


def current_claim_from_advertisement(
    advertised: Any,
    *,
    capabilities: Sequence[str] = (),
    scope: Sequence[str] = (),
    trust: TrustFields | None = None,
) -> UseTimeClaim:
    """Build the use-time claim from a tool as it is advertised now.

    The same decomposition, applied to what the server advertises now
    rather than to what was installed then.  The advertised record
    carries no capability set, no scope and no trust fields either, so
    they are supplied by the caller in the same way.
    """
    interface = interface_from_schema(
        getattr(advertised, "schema", {}) or {},
        response=getattr(advertised, "response", None),
    )
    fingerprint = advertised.fingerprint()
    return UseTimeClaim(
        tool_name=fingerprint.tool_name,
        identity_digest=fingerprint.identity_digest,
        capabilities=tuple(capabilities),
        scope=tuple(scope),
        effects=SideEffects(),
        trust=trust if trust is not None else TrustFields(),
        interface=interface,
    )


# --------------------------------------------------------------------------
# 8. The gate
# --------------------------------------------------------------------------


class UseTimeGate:
    """The gate that runs at the moment a call is about to leave.

    It holds the **pinned** admission claim for each tool, the
    **approvals**, and asks the caller's authorizer -- with the actual
    arguments, when the authorizer can take them.

    The checks, in order:

    1. the use-time claim is compared with the pinned claim (a);
    2. the interface is compared part by part (d);
    3. the arguments are compared with the approved arguments (c);
    4. the authorizer is asked about **these** arguments (c).

    The order is load-bearing.  The claim comparison is first, because a
    tool that may now do more than it was admitted to do is the deeper
    problem, and a caller that only hears "you are not authorized for
    these arguments" has been told the smaller half.  The interface
    comparison is next, because an interface that moved makes the
    argument comparison meaningless -- the arguments were approved
    against a different interface.  The approval check is next, and the
    authorizer is last: the authorizer is the caller's decision, and it
    is asked once the rest is settled.

    The gate does not execute anything and does not decide
    authorization.  It asks the authorizer and reports the answer.

    The **form** of the authorizer is part of the report, because the
    answer depends on it: a three-argument authorizer was asked about
    the **arguments**, a two-argument one was asked about the **tool**,
    and a reader told only "the caller is authorized" cannot tell which
    question was answered.  So ``GateReport`` carries the form.

    And a caller that **needs** the arguments weighed can say so --
    ``require_argument_aware_authorizer=True`` -- and then a
    two-argument authorizer is an **abstention**
    (``mcp-authorizer-not-argument-aware``), not a pass.  That is the
    whole point of the flag: the gate cannot tell that the caller wanted
    an argument-aware authorizer unless the caller says so, and the
    flag is how the caller says so.
    """

    def __init__(
        self,
        *,
        authorizer: Callable[..., bool | None] | None = None,
        require_approval: bool = False,
        require_argument_aware_authorizer: bool = False,
    ) -> None:
        self._authorizer = authorizer
        self._require_approval = require_approval
        self._require_argument_aware_authorizer = require_argument_aware_authorizer
        self._pinned: dict[str, AdmissionClaim] = {}
        self._approvals: dict[str, Approval] = {}

    # -- the pinned claims ------------------------------------------------

    def pin(self, claim: AdmissionClaim) -> AdmissionClaim:
        """Pin a tool's admission claim.

        Pinning the **same** claim again is a no-op.  Pinning a
        **different** claim for an already-pinned tool is an **update**,
        and an update that grants more is refused by name -- the gate
        does not silently re-pin, because a re-pin that widens is the
        poisoning this slice exists to refuse.
        """
        if not isinstance(claim, AdmissionClaim):
            raise ValueError("admission claim is invalid")
        existing = self._pinned.get(claim.tool_name)
        if existing is None:
            self._pinned[claim.tool_name] = claim
            return claim
        findings = check_update(existing, claim)
        if findings:
            raise GateError(
                "the update to %r grants more than the pin allows"
                % claim.tool_name,
                findings=findings,
                tool_name=claim.tool_name,
            )
        self._pinned[claim.tool_name] = claim
        return claim

    def pinned_claim(self, tool_name: str) -> AdmissionClaim | None:
        """The pinned claim for a tool, if there is one."""
        return self._pinned.get(tool_name)

    @property
    def pinned_tools(self) -> tuple[str, ...]:
        return tuple(sorted(self._pinned))

    # -- the approvals ----------------------------------------------------

    def approve(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        *,
        model_digest: str = "",
    ) -> Approval:
        """Approve a call, and bind the arguments it was granted for.

        The approval binds the **argument digest**.  An approval that
        binds only the tool name binds a name, and a name does not say
        what the caller asked for.
        """
        if not isinstance(tool_name, str) or not tool_name:
            raise ValueError("tool_name must be a non-empty string")
        approval = Approval(
            tool_name=tool_name,
            argument_digest=digest_arguments(arguments),
            model_digest=model_digest,
        )
        self._approvals[tool_name] = approval
        return approval

    def approval_for(self, tool_name: str) -> Approval | None:
        """The approval for a tool, if there is one."""
        return self._approvals.get(tool_name)

    # -- the gate ---------------------------------------------------------

    def check(
        self,
        *,
        tool_name: str,
        client_id: str,
        arguments: Mapping[str, Any],
        current: UseTimeClaim | None = None,
    ) -> GateReport:
        """Run the gate on one call.

        ``current`` is the use-time claim: what the tool is now.  When it
        is absent the tool is assumed to be the one that was pinned, and
        only the argument-side checks run -- the gate says so by not
        pretending to have checked the claim.
        """
        if not isinstance(tool_name, str) or not tool_name:
            raise ValueError("tool_name must be a non-empty string")
        if not isinstance(client_id, str) or not client_id:
            raise ValueError("client_id must be a non-empty string")
        if not isinstance(arguments, Mapping):
            raise ValueError("arguments must be a mapping")

        pinned = self._pinned.get(tool_name)
        findings: list[GateFinding] = []

        # (1) The use-time claim against the pinned claim.
        if pinned is not None and current is not None:
            findings.extend(check_use_time_claim(pinned, current))

        # (2) The interface, part by part.
        if pinned is not None and current is not None:
            findings.extend(check_interface(pinned.interface, current.interface))

        # (3) The arguments against the approved arguments.
        approval = self._approvals.get(tool_name)
        if approval is None:
            if self._require_approval:
                findings.append(
                    GateFinding(
                        CALL_NOT_APPROVED,
                        "approval",
                        tool_name,
                        "the call was never approved",
                    )
                )
        elif approval.argument_digest != digest_arguments(arguments):
            findings.append(
                GateFinding(
                    ARGUMENTS_SUBSTITUTED,
                    "arguments",
                    tool_name,
                    "the arguments at the call are not the arguments that "
                    "were approved",
                )
            )

        # (4) The authorizer, asked about THESE arguments.
        #
        # A gate with **no** authorizer asks no question: there is no
        # authorizer to settle it, so there is nothing to abstain
        # about.  That is different from an authorizer that was asked
        # and answered "I cannot tell" -- which abstains.  Conflating
        # the two would make every ungated gate abstain, and an
        # abstention that is always on is not a finding.
        #
        # The **form** is measured first, because it decides what the
        # answer means.  A two-argument authorizer was asked about the
        # TOOL; its answer does not cover the arguments, and the report
        # says which question was asked.  When the caller has declared
        # that it needs the arguments weighed, the two-argument form is
        # an abstention -- the argument-aware question was never asked.
        form = self.authorization_form()
        if self._authorizer is not None:
            allowed = self._ask_authorizer(client_id, tool_name, arguments)
            if allowed is False:
                findings.append(
                    GateFinding(
                        ARGUMENTS_NOT_AUTHORIZED,
                        "authorization",
                        tool_name,
                        "the caller is not authorized to make this call",
                    )
                )
            elif allowed is None:
                findings.append(
                    GateFinding(
                        AUTHORIZATION_UNKNOWN,
                        "authorization",
                        tool_name,
                        "the authorization question could not be settled",
                    )
                )
            if (
                self._require_argument_aware_authorizer
                and form != AUTHORIZATION_FORM_ARGUMENTS
            ):
                # The caller declared that this call must be authorized
                # on its arguments, and the authorizer it supplied
                # cannot weigh arguments at all.  The argument-aware
                # question was never asked, so the question is unsettled
                # and an unsettled question is not a pass.
                #
                # It is reported **alongside** whatever the authorizer
                # answered, not instead of it: a refusal and a
                # mismatch are two different facts about the same call,
                # and a reader told only one of them has been told half.
                findings.append(
                    GateFinding(
                        AUTHORIZER_NOT_ARGUMENT_AWARE,
                        "authorization",
                        tool_name,
                        "the authorizer was asked about the tool and not "
                        "about the arguments, so the argument-aware "
                        "authorization question was never asked",
                    )
                )
        elif (
            self._require_argument_aware_authorizer
            and form != AUTHORIZATION_FORM_ARGUMENTS
        ):
            # The caller declared that this call must be authorized on
            # its arguments, and there is **no authorizer at all**.  The
            # argument-aware question was never asked, so it is
            # unsettled -- and an unsettled question is not a pass.
            findings.append(
                GateFinding(
                    AUTHORIZER_NOT_ARGUMENT_AWARE,
                    "authorization",
                    tool_name,
                    "there is no authorizer, so the argument-aware "
                    "authorization question was never asked",
                )
            )

        if not findings:
            return GateReport(ADMIT, (), tool_name, form)

        # An unknown authorization is an **abstention**, not a denial:
        # the gate could not settle the question, and it says so.  A
        # **refusal** outranks an abstention, though: a caller that was
        # told "no" is told "no", whatever else was unsettled.
        if any(
            finding.reason not in USE_GATE_ABSTENTIONS for finding in findings
        ):
            outcome = DENY
        else:
            outcome = ABSTAIN
        return GateReport(outcome, tuple(findings), tool_name, form)

    def authorization_form(self) -> str:
        """Which question this gate asks its authorizer.

        Measured from the callable's own signature, so the answer is a
        fact about the authorizer and not an assumption.  A callable
        whose signature cannot be read is taken as the **tool** form,
        because that is the form every existing authorizer in the tree
        has.
        """
        if self._authorizer is None:
            return AUTHORIZATION_FORM_NONE
        if _takes_arguments(self._authorizer):
            return AUTHORIZATION_FORM_ARGUMENTS
        return AUTHORIZATION_FORM_TOOL

    def authorizer_is_argument_aware(self) -> bool:
        """Whether the authorizer can weigh the arguments at all."""
        return self.authorization_form() == AUTHORIZATION_FORM_ARGUMENTS

    def _ask_authorizer(
        self, client_id: str, tool_name: str, arguments: Mapping[str, Any]
    ) -> bool | None:
        """Ask the author's authorizer about this call.

        The authorizer may take the arguments -- ``(client_id,
        tool_name, arguments)`` -- or not -- ``(client_id, tool_name)``.
        Which one it is is **measured**, not assumed: the gate inspects
        the callable's signature rather than catching a ``TypeError``.

        The distinction matters.  A ``TypeError`` raised *inside* the
        authorizer is the authorizer failing, and a gate that reads it as
        "wrong signature" would call the authorizer a second time with
        different arguments -- turning one failure into two, and
        possibly into a different answer.  So the signature is inspected
        first, and a wrong signature is a fact about the callable, not an
        exception to be caught.

        A two-argument authorizer answers about the **tool**, not about
        the call.  The gate does not pretend otherwise: it records which
        question it asked, and a caller that wants the arguments weighed
        must supply an authorizer that takes them.
        """
        if self._authorizer is None:
            return None
        if _takes_arguments(self._authorizer):
            return self._authorizer(client_id, tool_name, dict(arguments))
        return self._authorizer(client_id, tool_name)


def _takes_arguments(authorizer: Callable[..., Any]) -> bool:
    """Whether an authorizer accepts the arguments as a third parameter.

    Measured from the callable's own signature.  A callable whose
    signature cannot be read -- a builtin, a C function, a partial
    without a signature -- is assumed to take the **tool** only, because
    the two-argument form is the one every existing authorizer in the
    tree already has.
    """
    import inspect

    try:
        signature = inspect.signature(authorizer)
    except (TypeError, ValueError):
        return False
    positional = 0
    variadic = False
    for parameter in signature.parameters.values():
        if parameter.kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        ):
            positional += 1
        elif parameter.kind is inspect.Parameter.VAR_POSITIONAL:
            variadic = True
        elif parameter.kind is inspect.Parameter.KEYWORD_ONLY:
            # A keyword-only third parameter cannot be filled
            # positionally, so it does not make the authorizer
            # argument-aware in the way the gate calls it.
            continue
    return variadic or positional >= 3


class GateError(Exception):
    """A refusal from the gate, with its named findings."""

    def __init__(
        self,
        message: str,
        *,
        findings: Sequence[GateFinding] = (),
        tool_name: str = "",
    ) -> None:
        super().__init__(message)
        self.findings = tuple(findings)
        self.tool_name = tool_name

    @property
    def reasons(self) -> tuple[str, ...]:
        return tuple(finding.reason for finding in self.findings)


__all__ = [
    "ADMIT",
    "ABSTAIN",
    "ARGUMENTS_NOT_AUTHORIZED",
    "ARGUMENTS_SUBSTITUTED",
    "AUTHORIZATION_FORM_ARGUMENTS",
    "AUTHORIZATION_FORM_NONE",
    "AUTHORIZATION_FORM_TOOL",
    "AUTHORIZATION_UNKNOWN",
    "AUTHORIZER_NOT_ARGUMENT_AWARE",
    "CALL_NOT_APPROVED",
    "DENY",
    "INTERFACE_CONSTRAINTS_DRIFTED",
    "INTERFACE_ERRORS_DRIFTED",
    "INTERFACE_PARAMS_DRIFTED",
    "INTERFACE_RETURN_DRIFTED",
    "INTERFACE_UNREADABLE",
    "UPDATE_CAPABILITY_WIDENED",
    "UPDATE_EFFECTS_ADDED",
    "UPDATE_SCOPE_WIDENED",
    "UPDATE_TRUST_CHANGED",
    "USE_CAPABILITY_WIDENED",
    "USE_EFFECTS_CHANGED",
    "USE_GATE_ABSTENTIONS",
    "USE_GATE_REFUSALS",
    "USE_SCOPE_WIDENED",
    "AdmissionClaim",
    "Approval",
    "ErrorModes",
    "GateError",
    "GateFinding",
    "GateReport",
    "InterfaceConstraint",
    "ParamSpec",
    "ReturnShape",
    "SideEffects",
    "ToolInterface",
    "TrustFields",
    "UseTimeClaim",
    "UseTimeGate",
    "check_interface",
    "check_update",
    "check_use_time_claim",
    "claim_from_install",
    "current_claim_from_advertisement",
    "digest_arguments",
    "interface_from_schema",
]
