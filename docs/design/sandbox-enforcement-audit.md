# Sandbox enforcement audit: proving containment instead of assuming it

Status: implemented (`components/northstar-agent-runtime/sandbox_enforcement_audit.py`,
`sandbox_guard.py`, `snapshot_seal.py`).
Version pins: `sandbox-enforcement-audit.v1`, `sandbox-guard.v1`,
`snapshot-seal.v1`.
Schema pins: `northstar.sandbox-enforcement-audit.v1`,
`northstar.sandbox-guard.v1`, `northstar.snapshot-seal.v1`.

## 1. The problem this slice solves

Northstar's sandbox surface is **split across five cooperating modules**, and
each one fails closed *in isolation*:

| module | what it owns | how it fails closed |
| --- | --- | --- |
| `tools/os_sandbox.py` | backend resolution (`auto`/`bwrap`/`process`), isolation classes (`none`/`fs`/`os`) | refuses when a capability probe fails |
| `tools/sandbox.py` | Landlock (`auto`/`on`/`off`), a JSON outcome report | an absent report reads as *not established* |
| `tools/seccomp.py` | the BPF denylist over escape primitives | refuses a malformed filter |
| `tools/capdrop.py` | the capability whitelist and drop report | refuses an unsupported capability set |
| `tools/pledge.py` | the semantic pledge layer | always fail-closed |

Ten more modules (`sandbox_bun`, `sandbox_deno`, `sandbox_docker`,
`sandbox_firecracker`, `sandbox_gvisor`, `sandbox_nsjail`, `sandbox_podman`,
`sandbox_pypy`, `sandbox_restrictedpython`, `sandbox_wasm`) are **config
generators**. They produce a config; a config is not an enforcement.

None of the fifteen asks the question that matters at the moment of the
spawn:

> **Did every layer that was DECLARED actually ENGAGE?**

That gap is a **false green**, and it has four shapes.

### 1.1 The four false-green classes

**Declared policy silently ignored.** A caller declares `landlock="on"`,
`seccomp="on"`, `capdrop` off. Each layer validates *its own* configuration,
so each is happy. Nothing checks that the layer which was supposed to enforce
at runtime is the layer that *did* enforce.

**Runtime silently falling back to a weaker isolation.** `backend="auto"` on a
host without bubblewrap resolves to the `process` backend, and the process
backend without Landlock has isolation class `none` -- the command reaches
the whole host filesystem. `resolve_isolation_class` *reports* that class;
nothing required the caller to compare it against what it asked for. The run
goes on.

**User-notification TOCTOU on CONTINUE.** A gate that asks a human and then
acts on the answer is safe only if the answer is bound to the thing approved.
If the notification says "continue" and the action is re-derived afterwards,
the approval covers a different action than the one taken.

**Partial enforcement.** A layer is present but only partially enforced --
Landlock rules dropped, a seccomp filter that admits what it should deny.

## 2. The mechanism

### 2.1 The audit is a gate, not a report

`pre_spawn_audit(declared, ...)` returns an `EnforcementAudit` whose
`allow_spawn` is False unless every declared layer is **established**. Three
properties make it different from a report generator:

1. **It probes; it does not re-read configuration.** The isolation probe is a
   real syscall attempt inside the real backend. A layer that says it is on
   but does not stop the syscall is `degraded`, and a degraded layer fails the
   audit.
2. **Unknown is not established.** A layer whose state cannot be proven on
   this host is `unknown`. Unknown fails the audit when the layer was
   required.
3. **The refusal is attributed to its cause.** Every refusal names the layer,
   the class and the evidence.

### 2.2 The real probes

| probe | what it does | what proves it |
| --- | --- | --- |
| `probe_bwrap_enforcement` | runs a child under bwrap that writes a `ran` marker *inside* the allowed set and a `marker` *outside* it | `established` only when the child ran AND the outside write was refused |
| `probe_landlock_enforcement` | runs a child under the Landlock loader with an inheritable report fd, then parses the JSON report with `landlock_report` | `established` only when the report says the rules applied AND the out-of-scope write was refused |
| `probe_seccomp_enforcement` | runs a child under the seccomp loader that creates an AF_INET socket | `established` only when the socket creation was denied |

Each probe has a **control tooth** in the test set: run the same child
*without* the sandbox and show that the write (or the socket) *succeeds*.
Without that control, "the marker is absent" is ambiguous -- it also reads
"the child never ran", which is a false green the probe would happily
report as confinement. The bwrap probe therefore requires an in-scope `ran`
marker, and reports `child_did_not_run` as **unknown** rather than
`established`.

### 2.3 The required layer set follows the RESOLVED backend

`backend="auto"` that falls back to `process` must not keep demanding the
bwrap layer -- that would make the audit fail for the wrong reason and hide
the real one. `_effective_backend()` resolves `auto` to `bwrap` only when the
bwrap probe is established, and the required-layer set is then derived from
the resolved backend. `CONTAINMENT_MATRIX` carries two columns per runtime
class for exactly this reason: `layers` (bwrap backend) and `process_layers`
(process backend), plus the isolation class the class must reach.

### 2.4 The supervisor decides

`supervisor_decision(audit)` turns an audit into an action. The caller does
not interpret the audit; the supervisor does, and the supervisor is the only
thing that can say `spawn`. When containment cannot be established the
supervisor **refuses** -- it does not fall back to a plain subprocess.

### 2.5 The guarded spawn: no fallback path

`sandbox_guard.guarded_run_sandboxed()` is the integration layer:

1. run the audit;
2. ask the supervisor;
3. on refusal, **never call the runner**;
4. on approval, run the sandbox and then check the **result's** isolation
   class -- a runner that reports a weaker class than the audit approved is a
   refusal, not a warning.

There is no branch in that function that reaches `subprocess`. The test
suite asserts this two ways: a behavioural tooth (every refusal case
asserts `runner.calls == []`) and a structural tooth (an AST walk of the
module proving no `subprocess`/`Popen` call and that the default runner is
`tools.os_sandbox.run_sandboxed`).

The status vocabulary is explicit: `enforced`, `partial`, `not_enforced`,
`refused`. `partial` is not collapsed into `not_enforced` -- a run that
reached *some* isolation is not the same outcome as one that reached none,
and an operator reading a status needs the difference.

### 2.6 Minimum safe component versions

A containment matrix is only meaningful if the components that implement it
are new enough to implement it. `MINIMUM_SAFE_VERSIONS` pins a floor per
component; `check_component_versions` reports a component below its floor as
a deviation, and a deviation goes **red** in the containment-matrix
regression rather than being noted in a comment.

`version_at_least` compares **numerically**, not lexically: `0.10.0` is
greater than `0.9.0`, which a string comparison gets backwards.

The required-component set depends on the runtime class, so a host without
docker is not "unsafe" for the `wasm` class.

### 2.7 The eBPF admission rule is default-deny

Loading an eBPF program is a privilege-escalation primitive, so
`admit_ebpf()` refuses unless **all** of these hold:

* the host allows unprivileged bpf;
* the verifier's patch state shows the program was accepted **with verifier
  patch state** (not merely "the program loaded");
* JIT hardening is on (`bpf_jit_harden`);
* the capability bounds are declared;
* the verifier state and the JIT state **agree**.

The last one is the interesting case. The verifier and the JIT are separate
pieces of state and they can diverge: a program can be accepted by the
verifier with a program state the JIT later executes differently. A host
that cannot show the two agree reports **unknown** and the load is refused.

`probe_ebpf_host()` returns `None` when the host exposes no readable facts.
It never invents verifier state: an absent fact is not a passing fact.

### 2.8 Approval binding (the TOCTOU class)

`approval_for(request, ...)` records a digest of the request body *and* the
digest of the request itself. `approval_binds(approval, request)` verifies
the approval's own digest (so a hand-edited approval is refused) **and**
that its recorded request digest equals the digest of the request being
executed *now* (so an approval for a different action is refused). The audit
refuses with `deny:approval_not_bound` when the binding does not hold.

## 3. Host helpers are sandboxed too

`tools/code.py:_run_git` ran `git` through a plain `subprocess.run`,
**outside** the sandbox. A host helper that escapes the sandbox is not a
host helper; it is a hole with a convenient API. `_run_git` now builds a
`SandboxRequest` and calls `run_sandboxed(request, backend="auto")`, mapping
`SandboxError` to `ToolAccessError`. There is no plain-subprocess fallback.

Two details the fix required:

* the sandbox reserves `PATH`, `HOME`, `TMPDIR` and `LD_*`, so `_git_environment()`
  now returns only `GIT_OPTIONAL_LOCKS` and `GIT_TERMINAL_PROMPT`;
* `SandboxRequest` gained a `stdin` field, because `git apply` needs to read
  a patch on the sandboxed stdin. `tools/os_sandbox.py` writes the bytes,
  flushes and closes the pipe before the selector loop.

## 4. Snapshots are authenticated-encrypted, and clones carry no secrets

`snapshot_seal.py` seals a snapshot payload with encrypt-then-MAC
(HMAC-SHA256 keystream + an HMAC tag over `nonce || ciphertext ||
associated_data`). `open_snapshot` fails closed: a wrong key, a truncated
ciphertext, a flipped bit or a mismatched associated-data string all raise
`SnapshotSealError` rather than returning a partial plaintext.
`write_sealed_snapshot` writes atomically and never writes plaintext.

The **clone boundary** is a separate concern from the seal: a sealed snapshot
can still *contain* secrets, and cloning it copies them. `clone_state()`
drops and reports every key in a forbidden category --

| category | what it covers |
| --- | --- |
| `credential` | a value the credential detector recognises |
| `entropy` | an entropy/nonce material key |
| `env_secret` | an environment-secret key name |
| `nonce` | a nonce key name |
| `tls_state` | a TLS/session-state key name |

-- and returns a `CloneState` naming every key it refused and why. The
refusal is **reported, not silent**: a clone that quietly dropped the
secret would look like a successful clone.

## 5. Taint labels survive serialization and literal construction

`provenance_taint.py` gained three functions:

* `labels_survive(before, after)` -- compares the input label set against the
  labels carried by *after*, whether *after* is a `TaintedValue` or a
  serialization envelope carrying a `"labels"` list;
* `serialization_preserves_labels(value, serializer=...)` -- the labels ride
  **alongside** the payload, never inside it, so a serializer cannot strip
  them by accident;
* `literal_construction_preserves_labels(value, builder)` -- the builder gets
  the unwrapped payload and the result is wrapped in a `TaintedValue` that
  carries the labels.

The last one is **fail-closed against relabelling**: if the builder's own
label set is *disjoint* from the input's, the construction is refused. A
builder that stamps a different provenance onto the value is refused; a
builder that adds its own labels merges with the input's.

## 6. What is driven, for real

174 new teeth across five test files:

| file | tests | what it drives |
| --- | --- | --- |
| `tests/test_sandbox_enforcement_audit.py` | 84 | the four false-green classes, the containment matrix, the version floors, the eBPF admission, the live probes **with their controls**, fail-closed configuration, and the module's own discipline (no wall clock, stdlib-only, version pins) |
| `tests/test_sandbox_guard.py` | 26 | the guarded spawn: normal runs, every refusal with `runner.calls == []`, partial enforcement, and the AST proof that there is no fallback |
| `tests/test_host_helper_sandbox.py` | 9 | `tools/code.py` has no plain-subprocess spawn, routes through `run_sandboxed`, reports a real isolation class, and feeds the sandboxed stdin |
| `tests/test_snapshot_seal.py` | 33 | the seal round-trip, the file holds no plaintext, every tamper is refused, and the clone boundary refuses each forbidden category |
| `tests/test_taint_label_preservation.py` | 22 | serialization and literal construction keep the labels, and relabelling is refused |

**Normal sandboxed execution still works.** The live probes are the
evidence: a bwrap-confined child runs and the outside write is refused; a
Landlock-confined child runs and the out-of-scope write is refused; a
seccomp-confined child runs and the socket creation is denied -- and in each
case the *control* (the same child without the sandbox) is shown to succeed.

## 7. Two false greens this slice found in itself

The teeth were red before the fix, and both reds were real:

* **The bwrap probe reported `established` for a bwrap that never ran.** The
  probe checked only that the outside marker was absent -- and a child that
  never ran also leaves no marker. The probe now requires an in-scope `ran`
  marker and reports `child_did_not_run` as **unknown**.
* **`backend="auto"` still demanded the bwrap layer after falling back.** The
  required-layer set is now derived from the **resolved** backend, and the
  containment matrix carries a `process_layers` column.

A third was found by the module's own self-check: `main()` asserted that
every required component was at or above its floor while the fixture passed
*module names* as versions. `probe_component_versions()` was added, and the
required-component set became runtime-class dependent.

## 7.1 The mutant probe

`w7tmp/s32/s32_mutant_probe.py` (window scratch): 39 mutants, each changing
ONE behaviour, each required to be noticed by the teeth. A stale pattern is
reported SKIPPED, never as a survivor.

The **first** run had **5 survivors**, and all five were real test gaps
rather than no-op mutants:

| survivor | what the teeth did not see | the tooth that kills it |
| --- | --- | --- |
| the audit skips the approval binding | the teeth tested `approval_binds` as a *predicate*, never asserted that the **audit** refuses a broken approval | an audit whose approval has a broken own-digest must refuse with `deny:approval_not_bound` |
| `auto` never resolves to bwrap | only the *fallback* direction was tested, so a backend that never chose bwrap passed | an `auto` policy on a host with an established bwrap must report isolation `os` |
| the isolation class ignores the probe | the class was read from the declaration | a `bwrap` backend whose bwrap probe is degraded must report isolation `none` |
| the bwrap probe accepts an out-of-scope write | the only negative test used `/bin/false`, which never runs the child -- so the probe reported "never ran", not "degraded" | a **fake bwrap** that runs the child but drops every bind option must be reported `degraded` |
| the seccomp probe accepts an admitted socket | the same shape: the degraded branch was never reachable | a **fake loader** that runs the child without installing the filter must be reported `degraded` |

The last two are the interesting ones. A probe tested only against a
*missing* tool never exercises its degraded branch, because a missing tool
reads as `absent` and returns early. Reaching the branch needs a **fake
sandbox that runs the child for real** and only drops the confinement.
Without it the mutant survives -- and the mutant is exactly the false green
the module exists to catch.

## 8. Open items -- the honest remainder

* **The seal is stdlib HMAC-SHA256 encrypt-then-MAC, not a reviewed AEAD.**
  It is encrypt-then-MAC with an HMAC-SHA256 tag, which is sound, but it is
  not AES-GCM and it has not been through an external cryptographic review.
  **Still open by name.** The card's constraint was explicit: a reviewed AEAD
  only if one is already a declared dependency, and no reviewed crypto
  library is declared (`dependencies = []`), so this stays open rather than
  being closed with a new dependency.
* **The eBPF gate is a policy gate, not a loader.** It decides whether a
  load may be attempted; it does not load, and on a host that does not
  expose the verifier patch state it can only report unknown, which refuses.
* **The probes are Linux-only.** bwrap, Landlock and seccomp are Linux
  facilities. On another platform the probes report unknown and the audit
  refuses, which is the fail-closed behaviour but also means the runtime
  cannot sandbox there at all.
* **The containment matrix covers the runtime classes this slice names.** A
  class not in the matrix is not checked against one.

The next slice closed the first and third of the four remainders this
section used to name.  What it closed, and what it left open, is §9.

## 9. The call-site slice: the gate is no longer opt-in

### 9.1 What changed

`tools/shell.py` no longer calls `run_sandboxed` directly. It builds the
`DeclaredPolicy` the host's own configuration describes, asks an **approval
issuer** for an approval bound to the request digest, and hands both to
`guarded_run_sandboxed`. A refusal -- no approval, or an audit refusal --
means **the command does not spawn**, and the refusal says so by name, with
the machine-readable denial codes travelling with it in
`data["enforcement_status"] == "refused"`.

Three files changed shape in the process, and two of the changes were
defects this slice found in the previous slice's own work:

* **The host's backend choice was being dropped.** The guard's default
  runner called `run_sandboxed(request)`, whose own default is `auto`, so a
  host that selected the **process** backend silently got bubblewrap
  instead. That is not a weaker boundary, so it did not read as a
  containment failure -- it read as a *stronger* one, and the declared
  policy and the run disagreed about which backend was in force. The guard
  now takes the backend as a parameter and passes it through.
* **The capability probe asked the wrong question.** It read the *host
  process's* own capability sets and asked whether they were already zero.
  A host whose process holds capabilities -- root, or a container with
  capabilities -- is exactly the host where dropping them matters, and the
  probe called that "degraded" and refused the spawn. A refusal that fires
  on the hosts that need the layer most is a false green of the opposite
  kind. The probe now runs a trivial child under the **launcher's own
  loader** and judges the report with the launcher's own
  `drop_report_enforced`, which is the instrument the real spawn uses.

### 9.2 The approval-issuer decision

The audit asks for a *containment* approval: "this exact request may be
spawned under the declared containment". That is **not** the question the
permission gate answers. The permission gate answers "may this tool run",
and it answers it before anyone has asked the host what containment the
host can deliver -- a permission decision cannot witness a containment
fact. The model cannot be the issuer either: it is the party the gate
constrains.

So the issuer is **the host's**. It is consulted **at spawn time**, so it
sees the request that is about to run rather than the request that was
authorized, and it returns an approval bound to *that* request's digest.
A payload rewritten between the issuer's answer and the spawn is refused.

The default is **DENY**: a host that has not configured an issuer gets no
approval and the audit refuses the spawn. The refusal names the opt-out
(`shell_audit_mode="off"`) and the other two ways to authorize the spawn,
so an operator is never left guessing.

**The default issuer.** A host that has not configured an issuer is not the
same as a host whose *policy* authorizes the tool. So when there is no host
issuer, `shell_approval.runtime_issuer` answers one narrow question using
the runtime's own permission engine: *would this call be authorized by a
rule that needs no human approval callback?* It answers by **reading** the
engine's configured policy (the allowed-tools set and the mode), not by
re-running the gate. That distinction is load-bearing:

* re-running the gate would reach the host approval callback, and a
  single-use human approval must not be consumed twice;
* a decision sourced from `host_callback` is refused by name, because
  replaying it as a containment approval would be a second, unearned
  grant.

**Host-declared verification commands** are the third case: a host that
puts a command in its own verification list *has* authorized that command,
so `verification.py` issues the approval for exactly the declared commands
and nothing else. The match is on a contiguous run of argv elements whose
joined text equals the declared command, so `sh -c "<declared>"` matches
and `sh -c "<declared>; rm -rf /"` does not.

### 9.3 The credential evidence beyond patterns

The previous slice's own remainder said the credential detector was
pattern-based and the **key-name set was the primary defence, not the
pattern**. The key-name set was closed, so a secret under a key nobody
wrote down was carried into the clone.

`credential_evidence.py` adds three signals, none of them a closed list:

| signal | what it is | what it fires on |
| --- | --- | --- |
| structured key | the key's *name* has a secret-bearing shape -- a word, not a name | `db_password`, `serviceToken`, `auth.header`, `signing_private_key` |
| value shape | the value is a long blob of one alphabet family | base64 / base32 / hex |
| entropy | Shannon entropy, in bits per character | the *requirement* of the shape signal, never a signal on its own |

Entropy is a requirement rather than a signal because entropy alone fires
on a git commit SHA, a SHA-256 digest, a UUID and a base64 PNG -- all of
which are ordinary state a clone must carry. So the exemptions are part of
the rule set: a hex value of a **digest length** (32 / 40 / 64 / 128) is an
identifier; a base64 value that decodes to a **known binary magic** (PNG,
JPEG, PDF, GIF, zip, gzip) is a file; a value containing whitespace is
prose.

None of the exemptions is universal: a key whose name says `password` is
refused whatever its value looks like, because the structured-key signal is
independent of the value.

### 9.4 What this slice leaves open, by name

* **The issuer is a host callable, and a host that does not call it gets
  no shell.** The default issuer covers the policy-authorized case; a host
  that authorizes Shell through a human approval callback must also
  configure `shell_approval_issuer`, or the shell is refused. This is
  deliberate -- the alternative is to replay a human approval -- but it
  means the two paths are not equivalent, and the docs must say so.
* **The default issuer reads the policy, not the decision.** If a host's
  policy authorizes Shell but the *call* was denied for some other reason
  (an argument policy, the offensive-tool rule, the bash parser), the
  default issuer would still approve the containment. The permission gate
  still refuses the call, so nothing runs -- but the issuer is not, by
  itself, evidence that the call was permitted.
* **The credential evidence is a heuristic.** A secret that is short, or
  that is prose, or that is a digest-length hex string under a neutral key,
  is still carried. The exemptions are the price of not refusing every
  SHA in the state.
* **The binary-magic exemption is header-based.** A base64 PNG is a PNG
  whatever its pixels are, so a blob whose *body* was changed keeps the
  exemption. A blob whose *header* was changed does not.
* **The capability probe now spawns.** It runs a trivial child under the
  loader, so it costs ~0.8 s per audit on this host. It is a real probe,
  and a real probe has a real cost.
* **The seal is still stdlib encrypt-then-MAC** (above).
* **The eBPF gate is still a policy gate, not a loader** (above).
* **The probes are still Linux-only** (above).

