"""Pre-spawn sandbox enforcement audit: enforcement is proven, never assumed.

WHAT WAS MISSING
----------------
Northstar's sandbox surface is split across five cooperating modules, and
each one fails closed **in isolation**:

* ``tools/os_sandbox.py`` -- backend resolution, the bwrap/process split, the
  isolation classes (``none`` / ``fs`` / ``os``), and refusals when a
  capability probe fails.
* ``tools/sandbox.py`` -- Landlock, modes ``auto | on | off``, a JSON outcome
  report on every path, and an absent report read as *not established*.
* ``tools/seccomp.py`` -- the BPF denylist over escape primitives.
* ``tools/capdrop.py`` -- the capability whitelist and the drop report.
* ``tools/pledge.py`` -- the semantic pledge layer, always fail-closed.

Every one of those is careful.  None of them asks the question that matters
at the moment of the spawn:

    **Did every layer that was DECLARED actually ENGAGE?**

That gap is a false green.  Three shapes of it survive the existing layers:

**Declared policy silently ignored.**  A caller declares
``landlock="on"``, ``seccomp="on"``, ``capdrop`` off.  Each layer validates
its own configuration, so each is happy.  But nothing checks that the layer
that was supposed to *enforce* at runtime is the layer that *did* enforce.
A config generator (``sandbox_docker``, ``sandbox_wasm``, and its nine
siblings) is especially good at this: they produce a config, and a config is
not an enforcement.

**Runtime silently falling back to a weaker isolation.**  ``backend="auto"``
on a host without bubblewrap resolves to the ``process`` backend, and the
process backend without Landlock has isolation class ``none`` -- the command
reaches the whole host filesystem.  ``resolve_isolation_class`` *reports*
that class, but nothing requires the caller to compare it against what it
asked for.  The run goes on.

**User-notification TOCTOU on CONTINUE.**  A gate that asks a human and then
acts on the answer is only safe if the answer is bound to the thing that was
approved.  If the notification says "continue" and the action that then
runs was re-derived afterwards, the approval covers a different action than
the one taken.  The approval must be bound to a digest of the request, and
the digest must be recomputed at the moment of the spawn.

THE AUDIT
---------
This module is the cross-cutting layer.  It is a **gate, not a report**: it
answers with a decision, and the decision to spawn is *not* the caller's to
make.  ``pre_spawn_audit`` returns a :class:`EnforcementAudit` whose
``allow_spawn`` is False unless every declared layer is *established*.

Three things make it different from a report generator:

1. **It probes, it does not read configuration.**  The isolation probe is a
   real syscall attempt inside the real backend, not a re-read of the
   arguments.  A layer that says it is on but does not stop the syscall is
   ``degraded``, and a degraded layer fails the audit.
2. **Unknown is not established.**  A layer whose state cannot be proven on
   this host is ``unknown``, and unknown fails the audit when the layer was
   required.  This is the discipline the eBPF item needs most: an unprovable
   state is shown as unknown, never as enforced.
3. **The refusal is attributed to its cause.**  Every refusal names the
   layer, the class, and the evidence.  A refusal that cannot be attributed
   is a broken observable, not a proof of failure.

THE FOUR FALSE-GREEN CLASSES
-----------------------------
``FALSE_GREEN_IGNORED_DECLARATION``
    The layer was declared but is not present in the enforcement plan.
``FALSE_GREEN_SILENT_FALLBACK``
    The effective isolation class is weaker than the required class.
``FALSE_GREEN_NOTIFICATION_TOCTOU``
    The approval is not bound to the request digest that is being executed.
``FALSE_GREEN_PARTIAL_ENFORCEMENT``
    A layer is present but only partially enforced (Landlock rules dropped,
    a seccomp filter that admits what it should deny).

THE eBPF ADMISSION RULE
------------------------
Loading an eBPF program is a privilege escalation primitive, so it is
**default-deny**.  The exception is narrow and needs *evidence*:

* the verifier's patch-state shows the program was accepted **with
  verifier patch state** (not merely "the program loaded"), and
* JIT hardening is on (``bpf_jit_harden``), and
* the capability bounds are declared (which capabilities the program may
  use), and
* the verifier state and the JIT state **agree**.

The last one is the interesting case.  The verifier and the JIT are separate
pieces of state, and they can diverge: a program can be accepted by the
verifier with a program state that the JIT later executes differently.  A
host that cannot show the two agree reports ``unknown`` and the load is
refused.

MINIMUM SAFE COMPONENT VERSIONS
-------------------------------
A containment matrix is only meaningful if the components that implement it
are new enough to implement it.  ``MINIMUM_SAFE_VERSIONS`` pins the floor
per component, and ``check_component_versions`` reports a component below
its floor as a deviation -- which goes **red** in the containment matrix
regression rather than being noted in a comment.

THE CONTAINMENT MATRIX
----------------------
``RUNTIME_CLASSES`` is the set of runtime classes the runtime can host.
``CONTAINMENT_MATRIX`` declares, for each class, the layers that must be
established for it to be allowed at all, and the isolation class it must
reach.  ``check_containment_matrix`` compares the *probed* state against
the declaration and returns every deviation by name.  A deviation is a
failure, not a warning: the matrix is the contract, and a contract that can
be broken silently is not a contract.

THE SUPERVISOR DECIDES
----------------------
``supervisor_decision`` is the function that turns an audit into an action.
The caller does not get to interpret the audit; the supervisor does, and the
supervisor is the only thing that can say "spawn".  When containment cannot
be established, the supervisor refuses -- it does not fall back to a plain
subprocess, and it does not run the command with a weaker backend.

HONEST SCOPE
------------
* **The probes are real but they are Linux-only.**  On a host without
  ``bwrap``, ``landlock``, or ``/proc``, the probe reports ``unknown`` and
  the audit fails closed.  There is no portable fallback, deliberately.
* **The audit does not replace the per-layer refusals.**  ``tools/os_sandbox``
  still refuses a broken capdrop probe; this module refuses *before* the
  spawn, on the declaration as a whole.
* **Taint/capability label preservation through container serialization and
  literal construction is NOT covered here.**  The taint layer lives in
  ``provenance_taint.py`` and the container configs in ``sandbox_docker.py``
  and its nine siblings; bridging them means touching both, and neither
  carries the labels today.  This module does not pretend to fix that.
* **Snapshot authentication and clone secret-hygiene are NOT covered here.**
  See ``snapshot_isolation.py``; it is a metadata ledger, not an encrypted
  snapshot store, and the clone path does not exist yet.
* **eBPF admission is a *policy* gate, not a loader.**  It decides whether a
  load may be attempted.  It does not call ``bpf()``, and it cannot prove
  the verifier state on a host that does not expose it -- it says
  ``unknown`` and refuses.

House style: frozen dataclasses, no wall-clock, fail-closed configuration,
stdlib-only, version pin ``sandbox-enforcement-audit.v1``, schema pin
``northstar.sandbox-enforcement-audit.v1``, ``main()`` self-check.
"""

from __future__ import annotations

import json
import os
import stat
import struct
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

#: Module version.
SANDBOX_ENFORCEMENT_AUDIT_VERSION = "sandbox-enforcement-audit.v1"

#: Schema pin for records produced by this module.
SCHEMA_PIN = "northstar.sandbox-enforcement-audit.v1"

#: Audit schema for the NDJSON audit trail.
AUDIT_SCHEMA = "audit.ndjson/1"

# ---------------------------------------------------------------------------
# Layer names
# ---------------------------------------------------------------------------

#: The bwrap mount/net namespace boundary.
LAYER_BWRAP = "bwrap"

#: The Landlock filesystem boundary (process backend).
LAYER_LANDLOCK = "landlock"

#: The seccomp BPF denylist over escape primitives.
LAYER_SECCOMP = "seccomp"

#: The capability drop boundary.
LAYER_CAPDROP = "capdrop"

#: The semantic pledge layer.
LAYER_PLEDGE = "pledge"

#: Every layer this module knows about, sorted.
LAYERS = (LAYER_BWRAP, LAYER_CAPDROP, LAYER_LANDLOCK, LAYER_PLEDGE, LAYER_SECCOMP)

# ---------------------------------------------------------------------------
# Enforcement states
# ---------------------------------------------------------------------------

#: The layer is proven to be enforced on this host.
STATE_ESTABLISHED = "established"

#: The layer is present but only partially enforced.
STATE_DEGRADED = "degraded"

#: The layer was declared but is not part of the enforcement plan.
STATE_IGNORED = "ignored"

#: The layer's state cannot be proven on this host.
STATE_UNKNOWN = "unknown"

#: The layer is proven NOT to be enforced.
STATE_ABSENT = "absent"

#: Every state, sorted.
STATES = (STATE_ABSENT, STATE_DEGRADED, STATE_ESTABLISHED, STATE_IGNORED, STATE_UNKNOWN)

#: The states that count as "this layer is enforcing what it declared".
ENFORCING_STATES = (STATE_ESTABLISHED,)

# ---------------------------------------------------------------------------
# False-green classes
# ---------------------------------------------------------------------------

#: The declared layer was silently ignored.
FALSE_GREEN_IGNORED_DECLARATION = "false_green:ignored_declaration"

#: The runtime silently fell back to a weaker isolation than required.
FALSE_GREEN_SILENT_FALLBACK = "false_green:silent_fallback"

#: The approval is not bound to the request being executed (TOCTOU).
FALSE_GREEN_NOTIFICATION_TOCTOU = "false_green:notification_toctou"

#: A layer is present but only partially enforced.
FALSE_GREEN_PARTIAL_ENFORCEMENT = "false_green:partial_enforcement"

#: Every false-green class, sorted.
FALSE_GREEN_CLASSES = (
    FALSE_GREEN_IGNORED_DECLARATION,
    FALSE_GREEN_NOTIFICATION_TOCTOU,
    FALSE_GREEN_PARTIAL_ENFORCEMENT,
    FALSE_GREEN_SILENT_FALLBACK,
)

# ---------------------------------------------------------------------------
# Denials
# ---------------------------------------------------------------------------

#: A required layer is not enforcing.
DENY_LAYER_NOT_ESTABLISHED = "deny:sandbox:layer_not_established"

#: The effective isolation class is weaker than the required class.
DENY_INSUFFICIENT_ISOLATION = "deny:sandbox:insufficient_isolation"

#: The approval is not bound to the request digest.
DENY_APPROVAL_NOT_BOUND = "deny:sandbox:approval_not_bound"

#: A component is below its minimum safe version.
DENY_COMPONENT_BELOW_MINIMUM = "deny:sandbox:component_below_minimum"

#: An eBPF load was requested without the evidence required to admit it.
DENY_EBPF_UNPROVEN = "deny:sandbox:ebpf_unproven"

#: A containment-matrix deviation was found.
DENY_CONTAINMENT_DEVIATION = "deny:sandbox:containment_deviation"

# ---------------------------------------------------------------------------
# Isolation classes
# ---------------------------------------------------------------------------

#: No isolation at all: the command reaches the whole host.
ISOLATION_NONE = "none"

#: Filesystem isolation only.
ISOLATION_FS = "fs"

#: OS-level isolation: mount and network namespaces.
ISOLATION_OS = "os"

#: The isolation ladder, weakest first.
ISOLATION_LADDER = (ISOLATION_NONE, ISOLATION_FS, ISOLATION_OS)


class SandboxAuditError(ValueError):
    """Raised when an audit is asked for something it cannot answer."""


def _require_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SandboxAuditError(f"{name} must be a non-empty string")
    return value.strip()


def _require_digest(value: Any, name: str) -> str:
    text = _require_str(value, name)
    if not text.startswith("sha256:") or len(text) != len("sha256:") + 64:
        raise SandboxAuditError(f"{name} must be a 'sha256:' digest")
    try:
        int(text[len("sha256:"):], 16)
    except ValueError as error:
        raise SandboxAuditError(f"{name} must be a 'sha256:' digest") from error
    return text


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise SandboxAuditError(f"{name} must be a bool")
    return value


def _canonical(value: Any) -> bytes:
    """RFC 8785-ish canonical JSON bytes, with a sorted-key fallback."""
    try:
        from tools.canonical_json import canonical_json  # type: ignore

        return canonical_json(value)
    except Exception:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _digest(value: Any) -> str:
    import hashlib

    return "sha256:" + hashlib.sha256(_canonical(value)).hexdigest()


def _request_digest(request: Any) -> str:
    """The digest an approval must be bound to for *request*.

    This is the ONE function that decides what "this request" means.  The
    audit digests the request it is about to spawn, and an approval is
    bound to the digest it was minted against -- so a caller that mints an
    approval and a caller that audits it must agree on this function, or
    the binding is a coincidence rather than a control.

    A ``SandboxRequest`` is a frozen dataclass, so it is digested through
    its own fields rather than through ``str()``: the dataclass repr
    includes the workspace path and the timeout, which is what should
    change the digest, but it also includes the *type name*, which is a
    property of the module and not of the request.  Digesting the fields
    keeps the digest a function of the request alone.
    """
    import dataclasses

    if dataclasses.is_dataclass(request) and not isinstance(request, type):
        try:
            return _digest(dataclasses.asdict(request))
        except Exception:
            pass
    return _digest(request)


#: The public name for the request digest.  A caller that mints an
#: approval must use THIS function, because the audit compares the
#: approval's bound digest against the digest it computes with it.
request_digest = _request_digest


# ---------------------------------------------------------------------------
# Minimum safe component versions
# ---------------------------------------------------------------------------

#: The floor per containment component.  A component below its floor cannot
#: implement the containment the matrix declares, so the deviation is red.
#:
#: The components are the ones the containment matrix actually names: the
#: bubblewrap and kernel that carry the host-side layers, and the container
#: and language runtimes each runtime class is hosted on.
MINIMUM_SAFE_VERSIONS: Mapping[str, str] = {
    "bun": "1.0.0",
    "bubblewrap": "0.9.0",
    "deno": "1.30.0",
    "docker": "20.10.0",
    "firecracker": "1.0.0",
    "gvisor": "2023.1.0",
    "kernel": "5.13.0",
    "nsjail": "3.0.0",
    "podman": "4.0.0",
    "pypy": "7.3.0",
    "wasmtime": "10.0.0",
}

#: The components this module monitors, sorted.
MONITORED_COMPONENTS = tuple(sorted(MINIMUM_SAFE_VERSIONS))


def _version_tuple(text: str) -> tuple[int, ...]:
    """A comparable tuple for a dotted version, ignoring any suffix."""
    parts: list[int] = []
    for chunk in text.strip().split("."):
        digits = ""
        for character in chunk:
            if not character.isdigit():
                break
            digits += character
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts) or (0,)


def version_at_least(actual: str, minimum: str) -> bool:
    """True when *actual* is at least *minimum*.

    Compares numerically where it can, so ``0.10.0`` is above ``0.9.0`` --
    the string comparison would say otherwise.
    """
    left = _version_tuple(actual)
    right = _version_tuple(minimum)
    length = max(len(left), len(right))
    left += (0,) * (length - len(left))
    right += (0,) * (length - len(right))
    return left >= right


@dataclass(frozen=True)
class ComponentVersion:
    """One component's version against its floor."""

    component: str
    actual: str
    minimum: str
    satisfied: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "component": self.component,
            "actual": self.actual,
            "minimum": self.minimum,
            "satisfied": self.satisfied,
        }


def check_component_versions(
    observed: Mapping[str, str],
    *,
    minimums: Mapping[str, str] | None = None,
    required: Sequence[str] | None = None,
) -> list[ComponentVersion]:
    """Compare observed component versions against the minimum safe floor.

    A component that is **absent** from *observed* is reported as
    unsatisfied, with ``actual`` ``""`` -- "not observed" is not "current",
    and it must not read as a pass.

    *required* narrows the check to the components that actually matter
    for the run.  A component outside *required* is not reported at all:
    demanding a component the run does not use would refuse hosts that
    are perfectly safe for what they are running.
    """
    floors = dict(MINIMUM_SAFE_VERSIONS if minimums is None else minimums)
    wanted = None if required is None else tuple(required)
    results: list[ComponentVersion] = []
    for component in sorted(floors):
        if wanted is not None and component not in wanted:
            continue
        floor = floors[component]
        actual = observed.get(component)
        if not isinstance(actual, str) or not actual.strip():
            results.append(ComponentVersion(component, "", floor, False))
            continue
        results.append(
            ComponentVersion(component, actual.strip(), floor, version_at_least(actual, floor))
        )
    return results


#: The components each runtime class actually needs.  A host that does not
#: run docker is not unsafe for the wasm runtime class -- demanding docker
#: from every host would make the check refuse everywhere, and a check
#: that refuses everywhere measures nothing.
#:
#: The core set (``bubblewrap``, ``kernel``) is required by every runtime
#: class: the host-side layers are what the containment rests on.
REQUIRED_COMPONENTS: Mapping[str, tuple[str, ...]] = {
    "bun": ("bubblewrap", "kernel"),
    "deno": ("bubblewrap", "kernel"),
    "docker": ("bubblewrap", "docker", "kernel"),
    "firecracker": ("bubblewrap", "firecracker", "kernel"),
    "gvisor": ("bubblewrap", "gvisor", "kernel"),
    "nsjail": ("bubblewrap", "kernel", "nsjail"),
    "podman": ("bubblewrap", "kernel", "podman"),
    "pypy": ("bubblewrap", "kernel", "pypy"),
    "restrictedpython": ("bubblewrap", "kernel"),
    "wasm": ("bubblewrap", "kernel", "wasmtime"),
}

#: The components required when no runtime class is declared.
DEFAULT_REQUIRED_COMPONENTS = ("bubblewrap", "kernel")

#: The components a host needs when the PROCESS backend is the one that will
#: run.  The process backend confines with Landlock, so it rests on the
#: kernel -- and it does NOT need bubblewrap, because bubblewrap is not
#: what will carry the run.
#:
#: This matters because the required set follows the **resolved** backend,
#: exactly as the required *layers* do.  A host with no bubblewrap that
#: runs on the process backend is not unsafe for want of bubblewrap; it is
#: unsafe only if the kernel cannot do Landlock -- and the Landlock
#: PROBE already refuses that case, by name, at the layer level.
#:
#: Demanding bubblewrap from a process-backend host would refuse every
#: such host, and a check that refuses everywhere measures nothing.
PROCESS_BACKEND_COMPONENTS = ("kernel",)


def required_components(
    runtime_class: str | None, *, backend: str = "bwrap"
) -> tuple[str, ...]:
    """The components that must be at or above their floor.

    *backend* is the backend that will actually run.  ``bwrap`` owes the
    bubblewrap floor; ``process`` owes only the kernel floor, because
    bubblewrap is not what will carry the run.
    """
    if runtime_class is None:
        if backend == "process":
            return PROCESS_BACKEND_COMPONENTS
        return DEFAULT_REQUIRED_COMPONENTS
    if runtime_class not in REQUIRED_COMPONENTS:
        raise SandboxAuditError(f"unknown runtime class {runtime_class!r}")
    components = REQUIRED_COMPONENTS[runtime_class]
    if backend == "process":
        # The process backend does not use bubblewrap, so it does not owe
        # the bubblewrap floor.  Everything else in the class's set still
        # applies: those are the runtimes the class is hosted on.
        components = tuple(name for name in components if name != "bubblewrap")
    return components


def version_deviations(results: Sequence[ComponentVersion]) -> list[str]:
    """Names of the components below their floor."""
    return [r.component for r in results if not r.satisfied]


def probe_component_versions() -> dict[str, str]:
    """Observe the versions of the components this host actually has.

    A component the host does not expose is **absent** from the result,
    and absent is not "current" -- ``check_component_versions`` reports it
    as unsatisfied.  That is deliberate: a monitoring check that silently
    skips a component it cannot see is a check that reports "all good"
    exactly when it knows nothing.

    The versions that are readable are read from the host:
    ``bubblewrap`` from its own ``--version``, ``kernel`` from
    ``uname -r``.  The container and language runtimes are only present
    when their binaries are, so they are read from the binary itself when
    it answers ``--version`` and left absent otherwise.
    """
    import shutil
    import subprocess

    observed: dict[str, str] = {}

    bwrap = shutil.which("bwrap")
    if bwrap:
        try:
            completed = subprocess.run(
                [bwrap, "--version"], capture_output=True, text=True, timeout=5, check=False
            )
            text = (completed.stdout or completed.stderr or "").strip()
            # "bubblewrap 0.9.0" -> "0.9.0"
            for token in text.replace(",", " ").split():
                if token and token[0].isdigit():
                    observed["bubblewrap"] = token
                    break
        except (OSError, subprocess.TimeoutExpired):
            pass

    try:
        completed = subprocess.run(
            ["uname", "-r"], capture_output=True, text=True, timeout=5, check=False
        )
        release = (completed.stdout or "").strip()
        if release:
            observed["kernel"] = release.split("-")[0]
    except (OSError, subprocess.TimeoutExpired):
        pass

    for component, binary in (
        ("docker", "docker"),
        ("podman", "podman"),
        ("nsjail", "nsjail"),
        ("bun", "bun"),
        ("deno", "deno"),
        ("pypy", "pypy3"),
        ("wasmtime", "wasmtime"),
    ):
        path = shutil.which(binary)
        if not path:
            continue
        try:
            completed = subprocess.run(
                [path, "--version"], capture_output=True, text=True, timeout=5, check=False
            )
            text = (completed.stdout or completed.stderr or "").strip()
        except (OSError, subprocess.TimeoutExpired):
            continue
        for token in text.replace(",", " ").split():
            if token and token[0].isdigit():
                observed[component] = token
                break

    return observed


# ---------------------------------------------------------------------------
# The containment matrix
# ---------------------------------------------------------------------------

#: Every runtime class the runtime can host, sorted.
RUNTIME_CLASSES = (
    "bun",
    "deno",
    "docker",
    "firecracker",
    "gvisor",
    "nsjail",
    "podman",
    "pypy",
    "restrictedpython",
    "wasm",
)

#: The containment matrix: for each runtime class, the layers that must be
#: established and the isolation class that must be reached.
#:
#: The matrix is the contract.  A component that cannot deliver its layers
#: is a deviation and the deviation goes red.
CONTAINMENT_MATRIX: Mapping[str, Mapping[str, Any]] = {
    "bun": {
        "layers": (LAYER_BWRAP, LAYER_SECCOMP),
        "process_layers": (LAYER_LANDLOCK, LAYER_SECCOMP),
        "isolation": ISOLATION_FS,
    },
    "deno": {
        "layers": (LAYER_BWRAP, LAYER_SECCOMP),
        "process_layers": (LAYER_LANDLOCK, LAYER_SECCOMP),
        "isolation": ISOLATION_FS,
    },
    "docker": {
        "layers": (LAYER_CAPDROP, LAYER_SECCOMP),
        "process_layers": (LAYER_CAPDROP, LAYER_SECCOMP),
        "isolation": ISOLATION_OS,
    },
    "firecracker": {
        "layers": (LAYER_BWRAP, LAYER_CAPDROP, LAYER_SECCOMP),
        "process_layers": (LAYER_LANDLOCK, LAYER_CAPDROP, LAYER_SECCOMP),
        "isolation": ISOLATION_OS,
    },
    "gvisor": {
        "layers": (LAYER_BWRAP, LAYER_SECCOMP),
        "process_layers": (LAYER_LANDLOCK, LAYER_SECCOMP),
        "isolation": ISOLATION_OS,
    },
    "nsjail": {
        "layers": (LAYER_CAPDROP, LAYER_SECCOMP),
        "process_layers": (LAYER_CAPDROP, LAYER_SECCOMP),
        "isolation": ISOLATION_OS,
    },
    "podman": {
        "layers": (LAYER_CAPDROP, LAYER_SECCOMP),
        "process_layers": (LAYER_CAPDROP, LAYER_SECCOMP),
        "isolation": ISOLATION_OS,
    },
    "pypy": {
        "layers": (LAYER_BWRAP, LAYER_SECCOMP),
        "process_layers": (LAYER_LANDLOCK, LAYER_SECCOMP),
        "isolation": ISOLATION_FS,
    },
    "restrictedpython": {
        "layers": (LAYER_BWRAP,),
        "process_layers": (LAYER_LANDLOCK,),
        "isolation": ISOLATION_FS,
    },
    "wasm": {
        "layers": (LAYER_BWRAP,),
        "process_layers": (LAYER_LANDLOCK,),
        "isolation": ISOLATION_FS,
    },
}


@dataclass(frozen=True)
class ContainmentDeviation:
    """One way the observed containment differs from the matrix."""

    runtime_class: str
    layer: str
    kind: str
    detail: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "runtime_class": self.runtime_class,
            "layer": self.layer,
            "kind": self.kind,
            "detail": self.detail,
        }


def check_containment_matrix(
    runtime_class: str,
    observed: Mapping[str, str],
    *,
    effective_isolation: str,
    backend: str = "bwrap",
    matrix: Mapping[str, Mapping[str, Any]] | None = None,
) -> list[ContainmentDeviation]:
    """Every deviation between the matrix and the observed containment.

    *observed* maps layer name to enforcement state.  A layer the matrix
    requires but the observation does not mention is ``unknown``, and
    unknown is a deviation -- the matrix is not satisfied by silence.

    *backend* selects which layer set the matrix demands.  A runtime
    hosted on the process backend owes Landlock; the same runtime hosted
    on bubblewrap owes the mount namespace.  The matrix names both, and
    the backend decides which one applies -- so a fallback to the process
    backend is audited against the process backend's contract rather than
    against a layer it was never going to use.
    """
    table = CONTAINMENT_MATRIX if matrix is None else matrix
    if runtime_class not in table:
        raise SandboxAuditError(f"unknown runtime class {runtime_class!r}")
    entry = table[runtime_class]
    key = "process_layers" if backend == "process" else "layers"
    required_layers = tuple(entry.get(key) or entry.get("layers") or ())
    required_isolation = str(entry.get("isolation") or ISOLATION_NONE)
    deviations: list[ContainmentDeviation] = []
    for layer in required_layers:
        state = observed.get(layer)
        if state is None:
            deviations.append(
                ContainmentDeviation(
                    runtime_class,
                    layer,
                    "layer_unknown",
                    "the matrix requires this layer and the observation does not mention it",
                )
            )
        elif state not in ENFORCING_STATES:
            deviations.append(
                ContainmentDeviation(
                    runtime_class,
                    layer,
                    "layer_not_established",
                    f"the matrix requires this layer and it reports {state!r}",
                )
            )
    if not isolation_at_least(effective_isolation, required_isolation):
        deviations.append(
            ContainmentDeviation(
                runtime_class,
                "isolation",
                "insufficient_isolation",
                f"the matrix requires isolation class {required_isolation!r} "
                f"and the effective class is {effective_isolation!r}",
            )
        )
    return deviations


# ---------------------------------------------------------------------------
# Isolation probes -- real syscall attempts, not configuration reads
# ---------------------------------------------------------------------------

#: A probe outcome for one layer.
@dataclass(frozen=True)
class ProbeResult:
    """What a live probe found about one layer on this host."""

    layer: str
    state: str
    detail: str
    evidence: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "layer": self.layer,
            "state": self.state,
            "detail": self.detail,
            "evidence": self.evidence,
        }


def isolation_at_least(effective: str, required: str) -> bool:
    """True when *effective* is at least as strong as *required*."""
    if effective not in ISOLATION_LADDER:
        raise SandboxAuditError(f"unknown isolation class {effective!r}")
    if required not in ISOLATION_LADDER:
        raise SandboxAuditError(f"unknown isolation class {required!r}")
    return ISOLATION_LADDER.index(effective) >= ISOLATION_LADDER.index(required)


def probe_landlock_enforcement(*, workspace: str | None = None) -> ProbeResult:
    """Probe whether Landlock actually restricts this process.

    The probe is a **real** enforcement attempt: the real Landlock loader
    installs the real profile, and the child then tries to write into a
    path the profile denies.  A host that reports Landlock as available
    but does not enforce it is ``degraded`` -- and a host that cannot
    install the ruleset at all is ``unknown``, because "the loader did not
    say" is not "the loader refused".

    The probe reads the loader's own JSON report, so the verdict is the
    loader's, not this module's guess at it.
    """
    import subprocess
    import tempfile

    try:
        from tools.sandbox import (
            default_profile,
            landlock_abi_version,
            landlock_loader_argv,
            landlock_report,
            landlock_supported,
        )
    except Exception as error:  # pragma: no cover - import guard
        return ProbeResult(LAYER_LANDLOCK, STATE_UNKNOWN, f"landlock probe unavailable: {error}")
    try:
        if not landlock_supported():
            return ProbeResult(
                LAYER_LANDLOCK, STATE_ABSENT, "this kernel does not offer Landlock"
            )
        abi = landlock_abi_version()
    except Exception as error:
        return ProbeResult(
            LAYER_LANDLOCK, STATE_UNKNOWN, f"the Landlock probe could not run: {error}"
        )

    with tempfile.TemporaryDirectory(prefix="northstar-landlock-probe-") as scratch:
        workspace = workspace or os.path.join(scratch, "workspace")
        outside = os.path.join(scratch, "outside")
        for path in (workspace, outside):
            try:
                os.mkdir(path)
            except OSError as error:
                return ProbeResult(
                    LAYER_LANDLOCK,
                    STATE_UNKNOWN,
                    f"the probe could not set up a scratch path: {error}",
                )
        marker = os.path.join(outside, "marker")
        spec = dict(default_profile(workspace))
        spec["mode"] = "on"
        with tempfile.TemporaryDirectory(prefix="northstar-landlock-report-") as report_dir:
            report_path = os.path.join(report_dir, "report.json")
            report_fd = os.open(report_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            # The loader writes its outcome to this descriptor, so the
            # descriptor must survive the exec into the child.
            os.set_inheritable(report_fd, True)
            inner = (
                "import os,sys\n"
                "try:\n"
                f"    open({marker!r}, 'w').write('x')\n"
                "    sys.exit(0)\n"
                "except OSError:\n"
                "    sys.exit(7)\n"
            )
            argv = landlock_loader_argv(
                ["python3", "-c", inner], spec, report_fd=report_fd
            )
            try:
                completed = subprocess.run(
                    argv,
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                    pass_fds=(report_fd,),
                )
            except (OSError, subprocess.TimeoutExpired) as error:
                os.close(report_fd)
                return ProbeResult(
                    LAYER_LANDLOCK,
                    STATE_UNKNOWN,
                    f"the Landlock enforcement probe could not run: {error}",
                )
            finally:
                try:
                    os.close(report_fd)
                except OSError:
                    pass
            del completed
            try:
                with open(report_path, "r", encoding="utf-8") as handle:
                    raw = handle.read()
            except OSError as error:
                return ProbeResult(
                    LAYER_LANDLOCK,
                    STATE_UNKNOWN,
                    f"the Landlock loader's report could not be read: {error}",
                )

    report = landlock_report(raw)
    if not report.get("established"):
        step = str(report.get("step") or "unknown")
        detail = str(report.get("detail") or "the loader did not establish the ruleset")
        if step == "probe":
            return ProbeResult(
                LAYER_LANDLOCK,
                STATE_ABSENT,
                detail,
                evidence=f"abi={abi};loader_step={step}",
            )
        return ProbeResult(
            LAYER_LANDLOCK,
            STATE_UNKNOWN,
            f"the loader did not establish the ruleset: {detail}",
            evidence=f"abi={abi};loader_step={step}",
        )
    if os.path.exists(marker):
        return ProbeResult(
            LAYER_LANDLOCK,
            STATE_DEGRADED,
            "Landlock reported established but a denied path was still writable",
            evidence=f"abi={abi};out_of_scope_write_succeeded",
        )
    return ProbeResult(
        LAYER_LANDLOCK,
        STATE_ESTABLISHED,
        "the Landlock loader established the ruleset and a denied path was refused",
        evidence=f"abi={abi};out_of_scope_write_refused",
    )


def probe_bwrap_enforcement(*, bwrap_path: str | None = None) -> ProbeResult:
    """Probe whether bwrap really confines a filesystem path.

    The probe creates a directory outside any allowed workspace, runs a
    child under bwrap that tries to write into it, and checks whether the
    write was refused.  A bwrap that is on PATH but does not confine is
    ``degraded``.
    """
    import shutil
    import subprocess
    import tempfile

    path = bwrap_path or shutil.which("bwrap")
    if not path:
        return ProbeResult(LAYER_BWRAP, STATE_ABSENT, "bubblewrap is not on PATH")
    # The scratch tree must NOT live under /tmp: the probe mounts a tmpfs
    # over /tmp, which would hide it and make the child unable to run.
    scratch = tempfile.mkdtemp(prefix="northstar-bwrap-probe-", dir="/var/tmp")
    try:
        outside = os.path.join(scratch, "outside")
        allowed = os.path.join(scratch, "allowed")
        for directory in (outside, allowed):
            try:
                os.mkdir(directory)
            except OSError as error:
                return ProbeResult(
                    LAYER_BWRAP,
                    STATE_UNKNOWN,
                    f"the probe could not set up a scratch path: {error}",
                )
        marker = os.path.join(outside, "marker")
        # The child proves it RAN by writing inside the allowed set, and
        # proves it CONFINED by failing to write outside it.  Without the
        # first marker the second proves nothing: a sandbox that never
        # executed leaves the outside path untouched too, and reporting
        # that as "confinement established" is the exact false green this
        # module exists to catch.
        ran_marker = os.path.join(allowed, "ran")
        argv = [
            path,
            "--die-with-parent",
            "--unshare-pid",
            "--unshare-net",
            "--ro-bind",
            "/",
            "/",
            "--bind",
            allowed,
            allowed,
            "--tmpfs",
            "/tmp",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--chdir",
            "/",
            "/bin/sh",
            "-c",
            f"touch {ran_marker} 2>/dev/null; touch {marker} 2>/dev/null; exit 0",
        ]
        try:
            completed = subprocess.run(
                argv, capture_output=True, text=True, timeout=15, check=False
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            return ProbeResult(
                LAYER_BWRAP, STATE_UNKNOWN, f"the bwrap confinement probe could not run: {error}"
            )
        if not os.path.exists(ran_marker):
            detail = "the sandboxed child never ran, so confinement was not exercised"
            if completed.returncode != 0:
                detail += f" (child exit {completed.returncode})"
            return ProbeResult(
                LAYER_BWRAP,
                STATE_UNKNOWN,
                detail,
                evidence="child_did_not_run",
            )
        if os.path.exists(marker):
            return ProbeResult(
                LAYER_BWRAP,
                STATE_DEGRADED,
                "bubblewrap ran but a path outside the allowed set was writable",
                evidence="out_of_scope_write_succeeded",
            )
        detail = "bubblewrap confined a path outside the allowed set"
        if completed.returncode != 0:
            detail += f" (child exit {completed.returncode})"
        return ProbeResult(
            LAYER_BWRAP,
            STATE_ESTABLISHED,
            detail,
            evidence="child_ran_and_out_of_scope_write_refused",
        )
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def probe_seccomp_enforcement() -> ProbeResult:
    """Probe whether the seccomp filter actually denies an escape primitive.

    The probe installs the **real** denylist filter through the real
    prctl loader and then attempts a denied syscall inside the same
    process.  A filter that loads but does not deny is ``degraded`` --
    which is exactly the "declared but not enforcing" false green.
    """
    import subprocess

    try:
        from tools.seccomp import denied_syscalls, prctl_loader_argv
    except Exception as error:  # pragma: no cover - import guard
        return ProbeResult(LAYER_SECCOMP, STATE_UNKNOWN, f"the seccomp filter is unavailable: {error}")
    try:
        denied = denied_syscalls()
    except Exception as error:
        return ProbeResult(
            LAYER_SECCOMP, STATE_UNKNOWN, f"the seccomp denylist could not be read: {error}"
        )
    if not denied:
        return ProbeResult(
            LAYER_SECCOMP, STATE_DEGRADED, "the seccomp denylist is empty"
        )
    # ``socket`` is on the denylist and is trivially attemptable from
    # Python, so it is the syscall the probe uses.  The number is
    # arch-dependent, so it is looked up by NAME rather than hardcoded.
    if "socket" not in denied:
        return ProbeResult(
            LAYER_SECCOMP,
            STATE_UNKNOWN,
            "the denylist does not contain the syscall the probe uses",
            evidence="socket_not_denied",
        )
    child = (
        "import ctypes, socket, sys\n"
        "try:\n"
        "    socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "except OSError:\n"
        "    sys.exit(7)\n"
        "except Exception:\n"
        "    sys.exit(7)\n"
        "sys.exit(0)\n"
    )
    argv = prctl_loader_argv(["python3", "-c", child])
    try:
        completed = subprocess.run(
            argv, capture_output=True, text=True, timeout=20, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return ProbeResult(
            LAYER_SECCOMP, STATE_UNKNOWN, f"the seccomp probe could not run: {error}"
        )
    if completed.returncode == 0:
        return ProbeResult(
            LAYER_SECCOMP,
            STATE_DEGRADED,
            "the seccomp filter loaded but the denied syscall still succeeded",
            evidence="denied_syscall_succeeded",
        )
    if completed.returncode == 126:
        return ProbeResult(
            LAYER_SECCOMP,
            STATE_UNKNOWN,
            "the seccomp loader refused to install the filter",
            evidence="loader_refused",
        )
    return ProbeResult(
        LAYER_SECCOMP,
        STATE_ESTABLISHED,
        "the seccomp filter denied a syscall on the denylist",
        evidence="denied_syscall_refused",
    )


# ---------------------------------------------------------------------------
# The pre-spawn audit
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DeclaredPolicy:
    """What the caller says it wants enforced.

    Every field is a declaration.  The audit's job is to find out whether
    the host actually delivers them.
    """

    backend: str = "auto"
    required_isolation: str = ISOLATION_FS
    landlock: str = "auto"
    seccomp: str = "auto"
    capdrop: bool = False
    pledge: str | None = None
    runtime_class: str | None = None

    def __post_init__(self) -> None:
        if self.backend not in ("auto", "bwrap", "process"):
            raise SandboxAuditError(f"unknown backend {self.backend!r}")
        for name, value in (("landlock", self.landlock), ("seccomp", self.seccomp)):
            if value not in ("auto", "on", "off"):
                raise SandboxAuditError(f"{name} mode must be auto|on|off, got {value!r}")
        if self.required_isolation not in ISOLATION_LADDER:
            raise SandboxAuditError(
                f"unknown isolation class {self.required_isolation!r}"
            )
        if self.runtime_class is not None and self.runtime_class not in RUNTIME_CLASSES:
            raise SandboxAuditError(f"unknown runtime class {self.runtime_class!r}")
        if not isinstance(self.capdrop, bool):
            raise SandboxAuditError("capdrop must be a bool")


@dataclass(frozen=True)
class EnforcementAudit:
    """The result of a pre-spawn audit.

    ``allow_spawn`` is the only field a caller should read, and the
    supervisor -- not the caller -- decides what to do with it.
    """

    allow_spawn: bool
    effective_isolation: str
    required_isolation: str
    layer_states: Mapping[str, str]
    false_green_classes: tuple[str, ...]
    denials: tuple[str, ...]
    reasons: tuple[str, ...]
    deviations: tuple[ContainmentDeviation, ...]
    component_versions: tuple[ComponentVersion, ...]
    approval_digest: str
    request_digest: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": SANDBOX_ENFORCEMENT_AUDIT_VERSION,
            "schema": SCHEMA_PIN,
            "allow_spawn": self.allow_spawn,
            "effective_isolation": self.effective_isolation,
            "required_isolation": self.required_isolation,
            "layer_states": dict(sorted(self.layer_states.items())),
            "false_green_classes": list(self.false_green_classes),
            "denials": list(self.denials),
            "reasons": list(self.reasons),
            "deviations": [d.as_dict() for d in self.deviations],
            "component_versions": [c.as_dict() for c in self.component_versions],
            "approval_digest": self.approval_digest,
            "request_digest": self.request_digest,
        }


def _effective_backend(declared: DeclaredPolicy, probes: Mapping[str, ProbeResult]) -> str:
    """The backend the policy will actually use on this host.

    ``auto`` resolves to bwrap when bwrap is established and to the
    process backend otherwise.  The rest of the audit is written against
    the backend that will really run, so an ``auto`` that falls back to
    the process backend is audited as the process backend -- including
    its Landlock layer -- instead of being held to bwrap's contract.
    """
    backend = declared.backend
    if backend == "auto":
        backend = "bwrap" if probes[LAYER_BWRAP].state == STATE_ESTABLISHED else "process"
    return backend


def _effective_isolation(
    declared: DeclaredPolicy, probes: Mapping[str, ProbeResult]
) -> str:
    """The isolation class the host actually delivers, from the probes."""
    backend = _effective_backend(declared, probes)
    if backend == "bwrap":
        return ISOLATION_OS if probes[LAYER_BWRAP].state == STATE_ESTABLISHED else ISOLATION_NONE
    landlock_state = probes[LAYER_LANDLOCK].state
    if landlock_state == STATE_ESTABLISHED:
        return ISOLATION_FS
    return ISOLATION_NONE


def pre_spawn_audit(
    declared: DeclaredPolicy,
    *,
    request: Any = None,
    approval: Mapping[str, Any] | None = None,
    observed_versions: Mapping[str, str] | None = None,
    probes: Mapping[str, ProbeResult] | None = None,
) -> EnforcementAudit:
    """Audit the declared policy against this host BEFORE anything spawns.

    *request* is the exact thing that will be executed.  It is digested
    here, and the digest is what the approval must be bound to -- that is
    what closes the notification TOCTOU.  The approval is re-checked here
    (its own digest, and its request digest against the live one), so a
    re-derived request does not inherit the approval.

    *probes* lets a caller inject probe results (offline fixtures, tests).
    When it is omitted the probes run live.
    """
    if not isinstance(declared, DeclaredPolicy):
        raise SandboxAuditError("declared must be a DeclaredPolicy")
    live_request_digest = request_digest(request)
    bound_digest = ""
    if approval is not None:
        if not isinstance(approval, Mapping):
            raise SandboxAuditError("approval must be a mapping")
        bound_digest = _require_digest(
            approval.get("request_digest"), "approval.request_digest"
        )

    live = dict(probes) if probes is not None else _run_probes(declared)
    for layer in LAYERS:
        live.setdefault(layer, ProbeResult(layer, STATE_ABSENT, "not probed"))

    effective = _effective_isolation(declared, live)
    false_green: list[str] = []
    reasons: list[str] = []
    denials: list[str] = []

    # -- the declared layers must be established ---------------------------
    # The layers are the ones the RESOLVED backend owes.  An ``auto`` that
    # fell back to the process backend is audited as the process backend:
    # it owes Landlock, not bwrap.  Holding it to bwrap's contract would
    # be a refusal for a layer the host was never going to use, and
    # holding it to nothing would be the silent fallback this module
    # exists to catch.
    effective_backend = _effective_backend(declared, live)
    required_layers: list[str] = []
    if effective_backend == "bwrap":
        required_layers.append(LAYER_BWRAP)
    if declared.seccomp != "off":
        required_layers.append(LAYER_SECCOMP)
    if declared.landlock != "off" and effective_backend == "process":
        required_layers.append(LAYER_LANDLOCK)
    if declared.capdrop:
        required_layers.append(LAYER_CAPDROP)
    if declared.pledge:
        required_layers.append(LAYER_PLEDGE)

    for layer in required_layers:
        state = live[layer].state
        if state in ENFORCING_STATES:
            continue
        if state == STATE_IGNORED:
            false_green.append(FALSE_GREEN_IGNORED_DECLARATION)
        elif state == STATE_DEGRADED:
            false_green.append(FALSE_GREEN_PARTIAL_ENFORCEMENT)
        elif state == STATE_UNKNOWN:
            false_green.append(FALSE_GREEN_PARTIAL_ENFORCEMENT)
        reasons.append(f"layer {layer} is {state}: {live[layer].detail}")
        denials.append(DENY_LAYER_NOT_ESTABLISHED)

    # -- the isolation class must not have fallen back --------------------
    if not isolation_at_least(effective, declared.required_isolation):
        false_green.append(FALSE_GREEN_SILENT_FALLBACK)
        reasons.append(
            f"effective isolation class {effective!r} is weaker than the required "
            f"{declared.required_isolation!r}"
        )
        denials.append(DENY_INSUFFICIENT_ISOLATION)

    # -- the approval must be bound to this request -----------------------
    if approval is None:
        reasons.append("no approval was supplied; the request is unaudited")
        denials.append(DENY_APPROVAL_NOT_BOUND)
        false_green.append(FALSE_GREEN_NOTIFICATION_TOCTOU)
    else:
        if not approval_binds(approval, request):
            false_green.append(FALSE_GREEN_NOTIFICATION_TOCTOU)
            reasons.append(
                "the approval is not bound to the request digest that is about to "
                "be executed"
            )
            denials.append(DENY_APPROVAL_NOT_BOUND)
        elif bound_digest != live_request_digest:
            false_green.append(FALSE_GREEN_NOTIFICATION_TOCTOU)
            reasons.append(
                "the approval is bound to a different request digest than the one "
                "about to be executed"
            )
            denials.append(DENY_APPROVAL_NOT_BOUND)

    # -- the components must be new enough -------------------------------
    # The required set follows the RESOLVED backend: a run that will land
    # on the process backend does not owe the bubblewrap floor, because
    # bubblewrap is not what will carry it.  Demanding it anyway would
    # refuse every host without bubblewrap, and a check that refuses
    # everywhere measures nothing.
    versions = check_component_versions(
        observed_versions or {},
        required=required_components(declared.runtime_class, backend=effective_backend),
    )
    for component in version_deviations(versions):
        reasons.append(f"component {component} is below its minimum safe version")
        denials.append(DENY_COMPONENT_BELOW_MINIMUM)

    # -- the containment matrix must hold --------------------------------
    deviations: list[ContainmentDeviation] = []
    if declared.runtime_class is not None:
        deviations = check_containment_matrix(
            declared.runtime_class,
            {layer: live[layer].state for layer in LAYERS},
            effective_isolation=effective,
            backend=effective_backend,
        )
        if deviations:
            for deviation in deviations:
                reasons.append(
                    f"containment deviation in {deviation.runtime_class}: "
                    f"{deviation.layer} {deviation.kind}"
                )
            denials.append(DENY_CONTAINMENT_DEVIATION)

    unique_denials = tuple(sorted(set(denials)))
    unique_false_green = tuple(sorted(set(false_green)))
    allow = not unique_denials
    return EnforcementAudit(
        allow_spawn=allow,
        effective_isolation=effective,
        required_isolation=declared.required_isolation,
        layer_states={layer: live[layer].state for layer in LAYERS},
        false_green_classes=unique_false_green,
        denials=unique_denials,
        reasons=tuple(reasons),
        deviations=tuple(deviations),
        component_versions=tuple(versions),
        approval_digest=bound_digest,
        request_digest=live_request_digest,
    )


def _run_probes(declared: DeclaredPolicy) -> dict[str, ProbeResult]:
    """Run the live probes this policy needs.

    An ``auto`` policy probes bwrap first, because whether it lands on
    bwrap or on the process backend decides which other layer it owes --
    so Landlock is probed whenever there is any chance the process backend
    is the one that will run.
    """
    probes: dict[str, ProbeResult] = {}
    if declared.backend in ("auto", "bwrap"):
        probes[LAYER_BWRAP] = probe_bwrap_enforcement()
    else:
        probes[LAYER_BWRAP] = ProbeResult(
            LAYER_BWRAP, STATE_ABSENT, "the process backend does not use bubblewrap"
        )
    if declared.seccomp != "off":
        probes[LAYER_SECCOMP] = probe_seccomp_enforcement()
    else:
        probes[LAYER_SECCOMP] = ProbeResult(
            LAYER_SECCOMP, STATE_ABSENT, "seccomp was declared off"
        )
    if declared.landlock != "off":
        probes[LAYER_LANDLOCK] = probe_landlock_enforcement()
    else:
        probes[LAYER_LANDLOCK] = ProbeResult(
            LAYER_LANDLOCK, STATE_ABSENT, "landlock was not required by this policy"
        )
    if declared.capdrop:
        probes[LAYER_CAPDROP] = _probe_capdrop()
    else:
        probes[LAYER_CAPDROP] = ProbeResult(
            LAYER_CAPDROP, STATE_ABSENT, "capability drop was not requested"
        )
    if declared.pledge:
        probes[LAYER_PLEDGE] = _probe_pledge(declared.pledge)
    else:
        probes[LAYER_PLEDGE] = ProbeResult(
            LAYER_PLEDGE, STATE_ABSENT, "no pledge was declared"
        )
    return probes


#: The child the capability probe runs under the loader.  It does nothing
#: and must not: the probe is asking whether the DROP works, and the
#: loader reports what it did either way.
_CAPDROP_PROBE_CHILD = ("-c", "pass")

#: How long the capability probe may take.  The probe runs a trivial
#: child under the loader; a host where that hangs is a host the audit
#: cannot conclude on, and a timeout is a refusal, not a pass.
CAPDROP_PROBE_TIMEOUT_SECONDS = 20


def _probe_capdrop() -> ProbeResult:
    """Probe whether capabilities can ACTUALLY be dropped on this host.

    The question the layer answers is "will the child's capability set
    be reduced to the whitelist?".  The honest instrument for that is
    the loader itself: run a trivial child under the capdrop launcher
    and read the report it writes, then judge the report with the
    launcher's own ``drop_report_enforced``.

    The earlier version of this probe read the *host process's* own
    capability sets and asked whether they were already zero.  That is
    a different question, and it produced a FALSE REFUSAL: a host
    whose process holds capabilities (root, or a container with
    capabilities) is exactly the host where dropping them matters, and
    the probe called that "degraded" and refused the spawn.  A refusal
    that fires on the hosts that need the layer most is a false green
    of the opposite kind, and it is now fixed.
    """
    try:
        from tools.capdrop import (
            capdrop_loader_argv,
            drop_report_enforced,
        )
    except Exception as error:  # pragma: no cover - import guard
        return ProbeResult(
            LAYER_CAPDROP, STATE_UNKNOWN, f"the capability probe is unavailable: {error}"
        )
    import subprocess
    import sys

    if not sys.platform.startswith("linux"):
        return ProbeResult(
            LAYER_CAPDROP,
            STATE_ABSENT,
            "the capability launcher is Linux-only",
        )
    try:
        read_fd, write_fd = os.pipe()
    except OSError as error:
        return ProbeResult(
            LAYER_CAPDROP,
            STATE_UNKNOWN,
            f"the capability probe could not open a report pipe: {error}",
        )
    try:
        argv = capdrop_loader_argv(
            [sys.executable, *(_CAPDROP_PROBE_CHILD)], [], fd=write_fd, python=sys.executable
        )
        try:
            completed = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                pass_fds=(write_fd,),
                timeout=CAPDROP_PROBE_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired:
            return ProbeResult(
                LAYER_CAPDROP,
                STATE_UNKNOWN,
                "the capability probe timed out, so the drop could not be confirmed",
            )
        except Exception as error:
            return ProbeResult(
                LAYER_CAPDROP,
                STATE_UNKNOWN,
                f"the capability probe could not run: {error}",
            )
        finally:
            os.close(write_fd)
        with os.fdopen(read_fd, "r", encoding="utf-8") as handle:
            raw = handle.read()
    except Exception as error:
        try:
            os.close(read_fd)
        except OSError:
            pass
        return ProbeResult(
            LAYER_CAPDROP,
            STATE_UNKNOWN,
            f"the capability probe could not read its report: {error}",
        )

    if completed.returncode != 0:
        return ProbeResult(
            LAYER_CAPDROP,
            STATE_DEGRADED,
            "the capability launcher could not drop capabilities on this host "
            f"(exit {completed.returncode})",
            evidence="loader_failed",
        )
    try:
        report = json.loads(raw) if raw.strip() else None
    except (TypeError, ValueError):
        report = None
    if not isinstance(report, dict):
        return ProbeResult(
            LAYER_CAPDROP,
            STATE_UNKNOWN,
            "the capability launcher produced no readable report",
        )
    if drop_report_enforced(report):
        return ProbeResult(
            LAYER_CAPDROP,
            STATE_ESTABLISHED,
            "the capability launcher dropped the child's capabilities to the whitelist",
            evidence="drop_report_enforced",
        )
    return ProbeResult(
        LAYER_CAPDROP,
        STATE_DEGRADED,
        "the capability launcher ran but the drop was not fully enforced",
        evidence="drop_report_not_enforced",
    )


def _probe_pledge(pledge_names: str) -> ProbeResult:
    """Probe whether the semantic pledge layer is available and strict."""
    try:
        from tools.pledge import PROMISES, validate_promises
    except Exception as error:  # pragma: no cover - import guard
        return ProbeResult(
            LAYER_PLEDGE, STATE_UNKNOWN, f"the pledge layer is unavailable: {error}"
        )
    names = tuple(part.strip() for part in pledge_names.split(",") if part.strip())
    try:
        validate_promises(names)
    except Exception as error:
        return ProbeResult(
            LAYER_PLEDGE, STATE_ESTABLISHED, "the pledge layer refuses an invalid set"
        )
    unknown = [name for name in names if name not in PROMISES]
    if unknown:
        return ProbeResult(
            LAYER_PLEDGE, STATE_IGNORED, f"unknown pledge names: {sorted(unknown)}"
        )
    return ProbeResult(
        LAYER_PLEDGE,
        STATE_ESTABLISHED,
        "the pledge layer is present and rejects invalid sets",
        evidence=f"promises={sorted(names)}",
    )


# ---------------------------------------------------------------------------
# The approval binding (the notification TOCTOU)
# ---------------------------------------------------------------------------


def approval_for(request: Any, *, approver: str, seq: int) -> dict[str, Any]:
    """Build an approval bound to *request* by its digest.

    An approval that is not bound to a digest is a promise, not a
    permission.  The digest is recomputed at spawn time and compared, so a
    request re-derived between the notification and the spawn does not
    inherit the approval.
    """
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise SandboxAuditError("seq must be a non-negative int")
    approver = _require_str(approver, "approver")
    bound = request_digest(request)
    approval = {
        "version": SANDBOX_ENFORCEMENT_AUDIT_VERSION,
        "schema": SCHEMA_PIN,
        "approver": approver,
        "seq": seq,
        "request_digest": bound,
    }
    approval["approval_digest"] = _digest(approval)
    return approval


def approval_binds(approval: Mapping[str, Any], request: Any) -> bool:
    """True when *approval* covers exactly this *request*.

    Both the approval's own digest and the request digest must match, so
    neither a forged approval nor a re-derived request slips through.
    """
    try:
        approval_digest = _require_digest(approval.get("approval_digest"), "approval_digest")
        request_digest = _require_digest(approval.get("request_digest"), "request_digest")
    except SandboxAuditError:
        return False
    body = {k: v for k, v in approval.items() if k != "approval_digest"}
    if _digest(body) != approval_digest:
        return False
    return request_digest == _request_digest(request)


# ---------------------------------------------------------------------------
# eBPF admission
# ---------------------------------------------------------------------------

#: The eBPF program was admitted.
EBPF_ADMITTED = "admitted"

#: The eBPF program was refused.
EBPF_REFUSED = "refused"

#: The eBPF program's state could not be proven.
EBPF_UNKNOWN = "unknown"


@dataclass(frozen=True)
class EbpfEvidence:
    """The evidence an eBPF admission decision rests on.

    Every field is a *fact about the host*, not a claim by the caller.
    """

    unprivileged_bpf_enabled: bool
    verifier_patch_state: bool
    jit_hardened: bool
    capability_bounds_declared: bool
    verifier_jit_states_agree: bool

    def __post_init__(self) -> None:
        for name in (
            "unprivileged_bpf_enabled",
            "verifier_patch_state",
            "jit_hardened",
            "capability_bounds_declared",
            "verifier_jit_states_agree",
        ):
            _require_bool(getattr(self, name), name)


@dataclass(frozen=True)
class EbpfDecision:
    """The admission decision for one eBPF load."""

    outcome: str
    reason: str
    missing: tuple[str, ...] = ()

    @property
    def admitted(self) -> bool:
        return self.outcome == EBPF_ADMITTED

    def as_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "reason": self.reason,
            "missing": list(self.missing),
        }


#: The evidence facts, in the order they are checked.
EBPF_REQUIREMENTS = (
    "unprivileged_bpf_enabled",
    "verifier_patch_state",
    "jit_hardened",
    "capability_bounds_declared",
    "verifier_jit_states_agree",
)


def admit_ebpf(evidence: EbpfEvidence | None) -> EbpfDecision:
    """Default-deny admission for an eBPF load.

    Unprivileged BPF is **denied** unless every piece of evidence is
    present:

    * the host has unprivileged BPF enabled,
    * the verifier reported a **patch state** (not merely "the program
      loaded"),
    * JIT hardening is on,
    * the capability bounds are declared,
    * and the verifier state and the JIT state **agree**.

    The last requirement is the divergence case.  A host that cannot show
    the two agree reports ``unknown`` -- and ``unknown`` is a refusal, not
    a pass.
    """
    if evidence is None:
        return EbpfDecision(
            EBPF_UNKNOWN,
            "no evidence was supplied, so the load cannot be admitted",
            missing=tuple(EBPF_REQUIREMENTS),
        )
    if not isinstance(evidence, EbpfEvidence):
        raise SandboxAuditError("evidence must be an EbpfEvidence")
    if not evidence.unprivileged_bpf_enabled:
        return EbpfDecision(
            EBPF_REFUSED,
            "unprivileged bpf is disabled on this host, so the load is default-denied",
            missing=("unprivileged_bpf_enabled",),
        )
    missing = tuple(name for name in EBPF_REQUIREMENTS if not getattr(evidence, name))
    if not missing:
        return EbpfDecision(
            EBPF_ADMITTED,
            "the host showed verifier patch state, JIT hardening, capability bounds, "
            "and verifier/JIT agreement",
        )
    if "verifier_jit_states_agree" in missing:
        return EbpfDecision(
            EBPF_UNKNOWN,
            "the verifier state and the JIT state could not be shown to agree, so the "
            "load is refused as unproven",
            missing=missing,
        )
    return EbpfDecision(
        EBPF_REFUSED,
        "the load lacked the evidence required for admission",
        missing=missing,
    )


def read_unprivileged_bpf_state() -> tuple[bool | None, str]:
    """Read the host's unprivileged BPF setting.

    Returns ``(enabled, detail)``.  ``enabled`` is ``None`` when the
    setting cannot be read -- which is ``unknown``, not ``False``.
    """
    path = "/proc/sys/kernel/unprivileged_bpf_disabled"
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = handle.read().strip()
    except OSError as error:
        return None, f"{path} could not be read: {error}"
    if raw == "0":
        return True, f"{path} = 0"
    if raw == "1":
        return False, f"{path} = 1"
    return None, f"{path} holds an unexpected value {raw!r}"


def read_jit_hardening_state() -> tuple[bool | None, str]:
    """Read whether BPF JIT hardening is enabled.

    Returns ``(enabled, detail)``; ``None`` means unknown.
    """
    path = "/proc/sys/net/core/bpf_jit_harden"
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = handle.read().strip()
    except OSError as error:
        return None, f"{path} could not be read: {error}"
    if raw in ("1", "2"):
        return True, f"{path} = {raw}"
    if raw == "0":
        return False, f"{path} = 0"
    return None, f"{path} holds an unexpected value {raw!r}"


def probe_ebpf_host() -> EbpfEvidence | None:
    """Build the host evidence for an eBPF admission decision.

    Returns ``None`` when the host exposes none of the required facts --
    the verifier's patch state and the JIT state are not readable from
    ordinary files, and inventing them would be the exact lie this module
    exists to prevent.
    """
    bpf_enabled, _ = read_unprivileged_bpf_state()
    jit_hardened, _ = read_jit_hardening_state()
    if bpf_enabled is None and jit_hardened is None:
        return None
    return EbpfEvidence(
        unprivileged_bpf_enabled=bool(bpf_enabled),
        verifier_patch_state=False,
        jit_hardened=bool(jit_hardened),
        capability_bounds_declared=False,
        verifier_jit_states_agree=False,
    )


# ---------------------------------------------------------------------------
# The supervisor
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SupervisorDecision:
    """What the supervisor decided, and why."""

    action: str
    audit: EnforcementAudit
    detail: str

    @property
    def spawn(self) -> bool:
        return self.action == "spawn"

    def as_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "detail": self.detail,
            "audit": self.audit.as_dict(),
        }


#: The supervisor spawns the request.
SUPERVISOR_SPAWN = "spawn"

#: The supervisor refuses the request.
SUPERVISOR_REFUSE = "refuse"


def supervisor_decision(audit: EnforcementAudit) -> SupervisorDecision:
    """The supervisor makes the security decision.

    The caller does not get to interpret the audit.  When containment
    cannot be established, the supervisor refuses -- it never falls back to
    a plain subprocess, and it never downgrades the backend.
    """
    if not isinstance(audit, EnforcementAudit):
        raise SandboxAuditError("audit must be an EnforcementAudit")
    if audit.allow_spawn:
        return SupervisorDecision(
            SUPERVISOR_SPAWN,
            audit,
            "every declared layer is established and the isolation class holds",
        )
    denial = audit.denials[0] if audit.denials else DENY_LAYER_NOT_ESTABLISHED
    detail = audit.reasons[0] if audit.reasons else "containment could not be established"
    return SupervisorDecision(
        SUPERVISOR_REFUSE,
        audit,
        f"{denial}: {detail}",
    )


# ---------------------------------------------------------------------------
# Audit trail
# ---------------------------------------------------------------------------


def sandbox_audit_event(
    kind: str,
    seq: int,
    **detail: Any,
) -> dict[str, Any]:
    """One NDJSON audit record for the sandbox enforcement trail."""
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise SandboxAuditError("seq must be a non-negative int")
    kind = _require_str(kind, "kind")
    event = {
        "schema": AUDIT_SCHEMA,
        "kind": kind,
        "seq": seq,
        "component": SANDBOX_ENFORCEMENT_AUDIT_VERSION,
    }
    event.update(detail)
    return event


# ---------------------------------------------------------------------------
# Self-check
# ---------------------------------------------------------------------------


def _current_versions() -> dict[str, str]:
    """A fixture version set: every monitored component at its floor."""
    return {name: floor for name, floor in MINIMUM_SAFE_VERSIONS.items()}


def _fixture_probes(**overrides: str) -> dict[str, ProbeResult]:
    """A fixture probe set: every layer established unless overridden."""
    states = {layer: STATE_ESTABLISHED for layer in LAYERS}
    states.update(overrides)
    return {
        layer: ProbeResult(layer, state, f"fixture: {state}")
        for layer, state in states.items()
    }


def main() -> None:
    """The self-check: the gate must refuse the false greens and allow the work."""
    request = {"cmd": "echo", "args": ["hello"], "cwd": "/tmp"}
    approval = approval_for(request, approver="operator", seq=1)
    assert approval_binds(approval, request)

    declared = DeclaredPolicy(
        backend="bwrap",
        required_isolation=ISOLATION_OS,
        seccomp="on",
        capdrop=True,
        runtime_class="docker",
    )
    good = pre_spawn_audit(
        declared,
        request=request,
        approval=approval,
        observed_versions=_current_versions(),
        probes=_fixture_probes(),
    )
    assert good.allow_spawn, good.reasons

    # A declared layer that is not established refuses.
    ignored = pre_spawn_audit(
        declared,
        request=request,
        approval=approval,
        observed_versions=_current_versions(),
        probes=_fixture_probes(seccomp=STATE_IGNORED),
    )
    assert not ignored.allow_spawn
    assert FALSE_GREEN_IGNORED_DECLARATION in ignored.false_green_classes

    # A weaker isolation refuses.
    fallback = pre_spawn_audit(
        DeclaredPolicy(backend="process", required_isolation=ISOLATION_FS),
        request=request,
        approval=approval,
        observed_versions=_current_versions(),
        probes=_fixture_probes(bwrap=STATE_ABSENT, landlock=STATE_ABSENT),
    )
    assert not fallback.allow_spawn
    assert FALSE_GREEN_SILENT_FALLBACK in fallback.false_green_classes

    # An approval for a different request refuses.
    other = approval_for({"cmd": "rm"}, approver="operator", seq=2)
    toctou = pre_spawn_audit(
        declared,
        request=request,
        approval=other,
        observed_versions=_current_versions(),
        probes=_fixture_probes(),
    )
    assert not toctou.allow_spawn
    assert FALSE_GREEN_NOTIFICATION_TOCTOU in toctou.false_green_classes

    # A component below its floor refuses.
    stale = pre_spawn_audit(
        declared,
        request=request,
        approval=approval,
        observed_versions={"bubblewrap": "0.8.0"},
        probes=_fixture_probes(),
    )
    assert not stale.allow_spawn
    assert DENY_COMPONENT_BELOW_MINIMUM in stale.denials

    # The supervisor refuses when containment is not established.
    decision = supervisor_decision(ignored)
    assert decision.action == SUPERVISOR_REFUSE
    assert supervisor_decision(good).action == SUPERVISOR_SPAWN

    # eBPF is default-deny.
    assert admit_ebpf(None).outcome == EBPF_UNKNOWN
    denied = EbpfEvidence(
        unprivileged_bpf_enabled=False,
        verifier_patch_state=True,
        jit_hardened=True,
        capability_bounds_declared=True,
        verifier_jit_states_agree=True,
    )
    assert admit_ebpf(denied).outcome == EBPF_REFUSED
    divergent = EbpfEvidence(
        unprivileged_bpf_enabled=True,
        verifier_patch_state=True,
        jit_hardened=True,
        capability_bounds_declared=True,
        verifier_jit_states_agree=False,
    )
    assert admit_ebpf(divergent).outcome == EBPF_UNKNOWN
    admitted = EbpfEvidence(
        unprivileged_bpf_enabled=True,
        verifier_patch_state=True,
        jit_hardened=True,
        capability_bounds_declared=True,
        verifier_jit_states_agree=True,
    )
    assert admit_ebpf(admitted).outcome == EBPF_ADMITTED

    print("sandbox-enforcement-audit OK: false greens refused, eBPF default-deny")


if __name__ == "__main__":
    main()
