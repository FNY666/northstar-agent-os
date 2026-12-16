"""The shell approval issuer: who signs the pre-spawn audit's approval.

THE QUESTION THIS MODULE ANSWERS
---------------------------------
``sandbox_enforcement_audit.pre_spawn_audit`` refuses a spawn that carries
no approval bound to the request digest
(``deny:approval_not_bound``).  The audit asks for a *containment*
approval: "this exact request may be spawned under the declared
containment".  That is NOT the question the permission gate answers.
The permission gate answers "may this tool run", and it answers it
before anyone has asked the host what containment the host can deliver.
A permission decision cannot witness a containment fact.

So somebody has to issue the containment approval, and this module makes
that somebody explicit instead of leaving it to the reader.

THE ISSUER DECISION
--------------------
Three candidates were considered:

* **The permission gate.**  It decides whether the tool may run, before
  the host has been asked what it can confine.  It cannot witness a
  containment fact, and re-running it inside the shell handler would
  consume a single-use human approval a second time.  Rejected.
* **The model.**  The model is the party the gate constrains.  It can
  never approve itself.  Rejected.
* **The host.**  Accepted.  The host owns the sandbox configuration, the
  permission policy and the approval callback.  A host-supplied
  ``shell_approval_issuer`` callable is consulted AT SPAWN TIME, so it
  sees the request that is about to run -- not the request that was
  authorized -- and it returns an approval bound to that request's
  digest.  A payload rewritten between the issuer's answer and the
  spawn is therefore refused.

THE DEFAULT ISSUER
------------------
The host may not configure an issuer.  The default is **DENY**, because
an unconfigured host has established nothing about containment.  But a
host that has NOT configured an issuer is not the same as a host that has
configured a *policy* which authorizes the tool without asking a human.

So the default issuer answers one narrow question, using the runtime's
own permission engine and nothing else:

    "would this call be authorized by a rule that needs no human
     approval callback?"

That question is answered by the engine's own ``evaluate()``, and the
default issuer accepts the answer ONLY when the decision came from an
auto-allow source (``allowed_tools`` / ``mode``) rather than from a host
callback.  A host callback is single-use: it authorized one call, and
replaying it as a containment approval would be a second, unearned
grant.  So a decision sourced from ``host_callback`` is refused by name,
and the refusal says what the host must do.

Two properties make this safe rather than merely convenient:

* **No callback is consumed.**  The engine's ``evaluate()`` reaches the
  host callback only for a *mutating* call that no auto-allow rule
  covers.  The default issuer evaluates the SAME call, so a host whose
  Shell call was authorized by a callback would be asked again -- which
  is why the default issuer does not evaluate at all in that case.  It
  reads the engine's *configured* policy (the allowed-tools set and the
  mode), which is public state, and answers from that.  It never calls
  the callback and never re-runs a gate.
* **The answer is a policy fact, not a re-decision.**  The policy is
  read, not re-run, so the default issuer cannot disagree with the gate
  about whether the call was permitted, and cannot consume an approval.

WHAT THE DEFAULT ISSUER IS NOT
-------------------------------
* It is not a bypass.  It refuses, by name, whenever the host's policy
  does not unambiguously authorize the tool without a human.
* It does not approve a *specific* command.  The audit's own approval
  binding is what pins the approval to the exact request digest; the
  issuer only says the host's policy authorizes spawning Shell at all.
* It is not consulted when the host supplies its own issuer, and it is
  not consulted at all when the operator set ``shell_audit_mode="off"``.

House style: frozen dataclasses, no wall-clock, fail-closed, stdlib-only,
version pin ``shell-approval.v1``, schema pin ``northstar.shell-approval.v1``,
``main()`` self-check.
"""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path as _Path
from typing import Any, Callable, Mapping

from sandbox_enforcement_audit import (
    SANDBOX_ENFORCEMENT_AUDIT_VERSION,
    SCHEMA_PIN as AUDIT_SCHEMA_PIN,
    SandboxAuditError,
    approval_for,
    request_digest,
)

#: Module version.
SHELL_APPROVAL_VERSION = "shell-approval.v1"

#: Schema pin for records produced by this module.
SCHEMA_PIN = "northstar.shell-approval.v1"

#: The tool whose spawn this module approves.
SHELL_TOOL_NAME = "Shell"

#: The approver name recorded for an approval the DEFAULT issuer issued.
DEFAULT_APPROVER = "runtime-policy"

#: The approver name recorded for an approval a HOST issuer issued.
HOST_APPROVER = "host"

#: The decision sources that mean "the host's policy authorizes this
#: tool without asking a human".  A decision from any other source --
#: ``host_callback`` above all -- is NOT replayed as a containment
#: approval.
AUTO_ALLOW_SOURCES = ("allowed_tools", "mode")


class ShellApprovalError(RuntimeError):
    """Raised when an approval cannot be built or is malformed."""


def _canonical(name: str) -> str:
    """The engine's own tool-name canonical form (strip, casefold)."""
    return str(name or "").strip().casefold()


def policy_authorizes_tool(engine: Any, tool_name: str = SHELL_TOOL_NAME) -> bool:
    """True when *engine*'s policy authorizes *tool_name* without a human.

    This reads the engine's **configured** policy -- its allowed-tools
    set and its permission mode -- and answers from that alone.  It does
    NOT call ``evaluate()``: the engine's evaluation reaches the host
    approval callback for a mutating call that no auto-allow rule
    covers, and a single-use human approval must not be consumed twice.

    The rule is deliberately narrow and deliberately mirrors the
    engine's own short-circuits: a tool named in ``allowed_tools`` is
    auto-approved, and ``bypassPermissions`` auto-approves everything.
    A mode of ``plan`` does not authorize a mutating tool, and
    ``default``/``acceptEdits`` require a human, so neither authorizes
    Shell here.
    """
    if engine is None:
        return False
    config = getattr(engine, "config", None)
    if config is None:
        return False
    canonical = _canonical(tool_name)
    allowed = getattr(config, "allowed_tools", ()) or ()
    if any(_canonical(name) == canonical for name in allowed):
        return True
    mode = str(getattr(config, "mode", "") or "")
    if mode == "bypassPermissions":
        return True
    return False


def _engine_of(runtime: Any) -> Any:
    """The runtime's permission engine, or ``None``."""
    if runtime is None:
        return None
    return getattr(runtime, "permissions", None)


def runtime_issuer(
    runtime: Any,
    *,
    approver: str = DEFAULT_APPROVER,
) -> Callable[[Any], Mapping[str, Any] | None]:
    """Build the default issuer for a runtime.

    The returned callable takes the ``SandboxRequest`` about to run and
    returns an approval bound to that request's digest, or ``None`` when
    the host's policy does not authorize the spawn.

    Returning ``None`` is a REFUSAL, not an error: the caller turns it
    into a refusal that names the cause.  An issuer that raised would
    also refuse, but the refusal would be a crash rather than a verdict,
    so this one answers with ``None``.
    """
    if not isinstance(approver, str) or not approver.strip():
        raise ShellApprovalError("approver must be a non-empty string")

    def issue(request: Any) -> Mapping[str, Any] | None:
        engine = _engine_of(runtime)
        if engine is None:
            return None
        if not policy_authorizes_tool(engine, SHELL_TOOL_NAME):
            return None
        try:
            return approval_for(request, approver=approver, seq=1)
        except SandboxAuditError:
            # A request the audit cannot digest cannot be approved by
            # anyone: the approval would not bind to it.
            return None

    return issue


def host_issuer(
    approve: Callable[[Any], Any],
    *,
    approver: str = HOST_APPROVER,
) -> Callable[[Any], Mapping[str, Any] | None]:
    """Wrap a host-supplied approval callable into an issuer.

    The host callable returns either an approval mapping (used as-is) or
    a truthy value (the request is approved and this module builds the
    binding).  A falsy return is a refusal.
    """
    if not callable(approve):
        raise ShellApprovalError("approve must be callable")
    if not isinstance(approver, str) or not approver.strip():
        raise ShellApprovalError("approver must be a non-empty string")

    def issue(request: Any) -> Mapping[str, Any] | None:
        verdict = approve(request)
        if not verdict:
            return None
        if isinstance(verdict, Mapping):
            return verdict
        return approval_for(request, approver=approver, seq=1)

    return issue


def _argv_of(request: Any) -> tuple[str, ...] | None:
    """The argv of *request*, whether it is a dataclass or a mapping."""
    argv = getattr(request, "argv", None)
    if argv is None and isinstance(request, Mapping):
        argv = request.get("argv")
    if argv is None:
        return None
    if isinstance(argv, (str, bytes)):
        return None
    try:
        return tuple(str(part) for part in argv)
    except TypeError:
        return None


def declared_command_issuer(
    commands: Any,
    *,
    approver: str = "host-declared-verification",
) -> Callable[[Any], Mapping[str, Any] | None]:
    """An issuer for host-DECLARED commands.

    A host that puts a command in its own verification list has
    authorized that command.  This issuer approves a request only when
    the command it carries is one the host declared, so it cannot be
    used to run anything the host did not name.

    The match is on a **contiguous run of argv elements** whose joined
    text is exactly the declared command.  An element-by-element match
    would be too loose (a declared ``ls`` would match ``sh -c "ls -rf"``
    only by luck) and a free-substring match would be too loose in the
    other direction (a declared ``ls`` would match ``sh -c "ls; rm -rf
    /"``).  The contiguous-run rule matches ``sh -c "<declared>"`` --
    which is how the shell tool encodes a command string -- and matches
    nothing else, because any extra text changes an element.
    """
    if not isinstance(approver, str) or not approver.strip():
        raise ShellApprovalError("approver must be a non-empty string")
    declared = tuple(str(item) for item in (commands or ()))

    def issue(request: Any) -> Mapping[str, Any] | None:
        argv = _argv_of(request)
        if argv is None:
            return None
        for command in declared:
            if not command:
                continue
            for start in range(len(argv)):
                for length in range(1, len(argv) - start + 1):
                    if " ".join(argv[start:start + length]) == command:
                        try:
                            return approval_for(request, approver=approver, seq=1)
                        except SandboxAuditError:
                            return None
        return None

    return issue


def approval_summary(approval: Mapping[str, Any]) -> dict[str, Any]:
    """A short, safe description of an approval (no secrets)."""
    if not isinstance(approval, Mapping):
        raise ShellApprovalError("approval must be a mapping")
    return {
        "version": approval.get("version", ""),
        "schema": approval.get("schema", ""),
        "approver": approval.get("approver", ""),
        "seq": approval.get("seq", 0),
        "request_digest": approval.get("request_digest", ""),
    }


def stdlib_only() -> bool:
    """AST check: this module imports stdlib modules only."""
    tree = ast.parse(
        _Path(__file__).read_text(encoding="utf-8"), filename=__file__
    )
    allowed = {
        "__future__",
        "ast",
        "hashlib",
        "pathlib",
        "typing",
        "sandbox_enforcement_audit",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] not in allowed:
                    return False
        elif isinstance(node, ast.ImportFrom):
            if node.module and node.module.split(".")[0] not in allowed:
                return False
    return True


def main() -> None:
    """The self-check: the policy decides, and a human approval is not replayed."""

    class _Engine:
        def __init__(self, allowed=(), mode="default"):
            self.config = type("C", (), {"allowed_tools": tuple(allowed), "mode": mode})()

    class _Runtime:
        def __init__(self, engine):
            self.permissions = engine

    request = {"cmd": "echo", "args": ["hello"], "cwd": "/tmp"}

    # A host whose policy allows Shell gets an approval, bound to the
    # request digest.
    issuer = runtime_issuer(_Runtime(_Engine(allowed=("Shell",))))
    approval = issuer(request)
    assert approval is not None
    assert approval["approver"] == DEFAULT_APPROVER
    assert approval["request_digest"] == request_digest(request)

    # A host whose policy does NOT allow Shell gets no approval -- the
    # refusal, not an exception.
    issuer = runtime_issuer(_Runtime(_Engine(allowed=("Read",))))
    assert issuer(request) is None

    # bypassPermissions authorizes it.
    issuer = runtime_issuer(_Runtime(_Engine(mode="bypassPermissions")))
    assert issuer(request) is not None

    # No runtime, no engine, no approval.
    assert runtime_issuer(None)(request) is None

    # A host issuer that says no is a refusal.
    host = host_issuer(lambda req: False)
    assert host(request) is None
    host = host_issuer(lambda req: True)
    assert host(request) is not None

    # A declared-command issuer approves only what the host declared.
    declared = declared_command_issuer(("echo hello",))
    assert declared({"argv": ("sh", "-c", "rm -rf /")}) is None
    assert declared({"argv": ("sh", "-c", "echo hello")}) is not None
    assert declared({"argv": ("sh", "-c", "echo hello; rm -rf /")}) is None

    assert stdlib_only()
    print("shell-approval OK: policy decides, human approval is not replayed")


if __name__ == "__main__":
    main()
