# INFRA — the agent sandbox iron rule

**Gap:** `INFRA-agent-sandbox-iron-rule`
**Tool:** `tools/agent_sandbox.py` (build + probe) · `hexapi/sandbox_exec.py`
(run) · `hexapi/sandbox_rule.py` (coverage)
**Test:** `tests/cases/infra_agent_sandbox.py` — 4 items, all PASS.

## The rule

> Any Hex agent that reads untrusted content **and** can run commands
> must run in a disposable container, read-only rootfs, no secrets, no
> shared dirs across tasks.

An agent that reads untrusted content is holding an **attacker's
words**. If it can also run commands, those words have a path to
execution. A prompt is not a boundary, a filter is not a boundary, and
"be careful" is not a boundary. The only boundary that holds is the one
the process cannot cross.

So the platform does not ask whether an agent is careful. It asks
whether the agent is **contained**, and it measures the containment from
the outside.

## The four probes

Each probe asks the container a question a policy or a well-behaved
agent cannot answer for itself.

| probe | the question | how it is answered |
|---|---|---|
| `disposable` | can another task take this container? | a second container with the same name is **refused** by docker, and the name is confirmed taken by a live container |
| `read_only_rootfs` | can the root filesystem be written? | the root mount's own options are read from `/proc/mounts` (`ro`), **and** a write to `/` and `/etc` is attempted **as uid 0** |
| `no_secrets` | is there a credential in the environment? | the container's **actual** environment is read and matched against the secret-name patterns |
| `no_shared_dirs` | is another task's directory visible? | the container's real mounts are read from docker, and another task's directory is looked up from inside |

A probe that **cannot run** is `measured: False` and never counts as a
pass. An unmeasured demand is not a met one.

### The measurement that nearly measured the wrong thing

The first version of the read-only probe tried to write a file and
failed — but it failed because the container ran as a **non-root user**,
not because the filesystem was read-only. The probe would have passed on
a container with a **writable** root filesystem.

The fix was to measure the property itself: the root mount's options
are read from `/proc/mounts`, and the write attempt is made **as uid 0**
so that a permission failure cannot be mistaken for a read-only
filesystem. The revert that drops `--read-only` now fails the probe.

## The enforcement

The rule is not satisfied by a policy document. It is satisfied when
the tool **actually runs** inside the container.

* `Tool.reads_untrusted` — the declaration. Ten of the twelve
  registered tools read content they do not control: a PE, an APK, an
  IPA, a JS bundle, a decompiled tree.
* `_run_tool` — the decision. It is made at the **one place the
  process is actually created**, so no adapter can forget it. An
  adapter that forgot would be a tool running on the host.
* `hexapi/sandbox_exec.py` — the run. The container is created with a
  read-only rootfs, `--cap-drop ALL`, `no-new-privileges`, no network,
  and the container's **own** environment (read from the image) rather
  than the host's.

### The mounts: exactly one writable

```
bind|/home/muse-newapi/platform-improve      |/plat|false   <- read-only
bind|<the job's own directory>               |/out |true    <- the only write
```

The writable mount is the **job's own** directory, not the whole
artifact root. That is what makes "no shared dirs" true rather than
aspirational: another job's directory is not mounted, so it is not
reachable from inside.

### The receipt is a measurement

The job's receipt carries the container's **actual** state — the root
mount's options, the mounts docker reports, the environment the
container really had — read back after the run. The container is
removed in a `finally`, so a failed run leaves nothing behind either.

## The path mapping, and the three bugs in it

The tool's argv is built from host paths, so those paths must mean the
same things inside the container. Three bugs, each found by the run
failing for the wrong reason:

1. **The program name was mapped.** `python3` became `/plat/python3`,
   which does not exist. The first argv element is not a path.
2. **The relative paths were resolved against the cwd.** The cwd is
   the job's output directory, so `tools/g3_reachability.py` resolved
   into the artifact directory. The platform's own tools are addressed
   from the platform **base**.
3. **The root could not read the artifact directory.** `--cap-drop ALL`
   removes `DAC_OVERRIDE`, so a root container could not read the
   analyst's files. The container now runs as the **host user**: the
   capabilities are dropped anyway, so nothing is gained by being root.

## The false downgrade the sandbox exposed

The first sandboxed run of the reachability filter reported the AES
decryptor as **UNREACHABLE** — the opposite of the host run. The cause
was not the sandbox: the adapter did not pass the APK, so the manifest
and the layouts were missing, and the entry points the sources cannot
show were not found.

That is the **worst** kind of wrong for this tool — a false downgrade
hides a real vulnerability. So the tool now **finds** the APK beside
the tree when it is not given one, and the test asserts that the
sandboxed run and the host run **agree**. A sandbox that changes the
answer is not a sandbox, it is a bug.

## The teeth

| # | the revert | what the probe reports |
|---|---|---|
| 1 | `--read-only` dropped | the read-only probe FAILS — the root mount is `rw` and the write to `/` succeeds |
| 2 | a credential added to the environment | the secrets probe FAILS and **names** the variable |
| 3 | a host directory bind-mounted in | the shared-dirs probe FAILS and **names** the bind |
| 4 | a probe that measures nothing | an unmeasurable probe makes the run **FAIL**, never PASS |

The fourth is the non-vacuity control: a probe that cannot run must
not let the run report success.

## What is NOT claimed

* This is not a way to run production work. It is a **measurement**:
  it builds the containment the rule demands and probes it.
* The coverage is by **declaration**. A tool that reads untrusted
  content and does not declare it is not covered — the declaration is
  the platform's own claim, and the rule checks that the claim is
  honoured, not that the claim is true.
* The container has no network. A tool that needs egress is out of
  scope for the iron rule as written.
