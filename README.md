# Northstar Agent OS

**A governed Agent OS control and execution layer for AI agents, currently hosted by Linux.**

> 中文名：北辰智能体系统

[English](README.md) · [简体中文](docs/README.zh-CN.md) · [繁體中文](docs/README.zh-TW.md) · [日本語](docs/README.ja.md) · [Español](docs/README.es.md) · [한국어](docs/README.ko.md) · [Français](docs/README.fr.md) · [Deutsch](docs/README.de.md) · [Português (Brasil)](docs/README.pt-BR.md) · [Italiano](docs/README.it.md) · [Türkçe](docs/README.tr.md) · [Tiếng Việt](docs/README.vi.md)

**In one sentence:** Northstar is a work-in-progress Agent OS control and execution layer. Today it ships as a Linux-hosted governed programming-agent runtime plus an optional userspace process supervisor; it does not replace the host OS and has no Android integration yet. `northstar code` solves a repository task in an isolated Git worktree and delivers a patch, host-owned verification receipts, and an audit trail. The lower-level `agent` and `run` paths remain available for general governed tasks.
> English is the canonical project entry. Translations mirror its scope and security claims; update them when this file changes.

## What it is

Northstar is for people who want to **hand work to an AI coworker** that operates with visible boundaries — not an unconstrained prompt-and-tools loop, and not a pile of libraries you must wire by hand.

- **Programming path:** `northstar code "…" --check "…"` — isolated worktree, a host-enforced `SubmitPlan` phase gate, structured repository tools, completion checks, patch and evidence bundle.
- **General product path:** `northstar agent "…"` — session transcript and per-turn checkpoints on by default.
- **Skill audit:** persisted transcripts record successful reads of SHA-256-pinned root `SKILL.md` files as `skill_loaded` events (path and digest only; no instruction body).
- **Kernel path:** `northstar run …` — every default explicit (embedding, CI, advanced operators).
- **Invariant:** every tool call crosses the permission gate, hooks, budget ceilings, and the audit trail. Policy may only tighten.

Product spine and roadmap: [docs/next-gen-agent-os.zh-CN.md](docs/next-gen-agent-os.zh-CN.md).  
Capability benchmark vs top agents: [docs/benchmark-top-agents-2026-09.zh-CN.md](docs/benchmark-top-agents-2026-09.zh-CN.md).  
Absorb / refuse rules: [docs/next-gen-agent-blueprint.zh-CN.md](docs/next-gen-agent-blueprint.zh-CN.md).

2026-11 ecosystem scan: [docs/ecosystem-survey-2026-11-25.zh-CN.md](docs/ecosystem-survey-2026-11-25.zh-CN.md).

Android-hosted assimilation direction (proposal only; not shipped): [Northstar Android host architecture](docs/architecture/northstar-assimilative-agent-os.zh-CN.md).

## What ships today
| Layer | What | Role |
| --- | --- | --- |
| **Product entry** | `northstar` / `bin/northstar` | Agent OS CLI (`code`, `agent`, `resume`; `run` is the explicit governed-loop path) |
| **Runtime** | `components/northstar-agent-runtime/` | Governed loop: events, lifecycle hooks, three-layer permission gate, turn/tool/USD ceilings, subagents, append-only sessions, safe-boundary compaction, span tracing, MCP, skills, plugins |
| **Userspace process supervisor** | `components/northstar-kernel/` (`bin/northstar-kernel`) | SQLite process table, priority admission, POSIX process-group supervision, singleton lock, crash recovery, resident `up --watch` with atomic heartbeat status, graceful shutdown, optional cgroup v2 limits/accounting, optional Landlock filesystem confinement, optional seccomp syscall denylist, optional user/mount/PID namespace launcher with private `/proc`, and optional rootfs/pivot_root view (all isolation default off; explicit requests fail closed) |
| **Execution adapter** | `components/northstar-codex-sidecar/` | Local Unix-socket worker: validates requests, runs Codex read-only, bounds I/O, redacts errors, cleans up timed-out process groups |
| **Contract** | `components/northstar-run-contract/` | Versioned Run Request/Receipt, expiring HMAC Run Binding, strict adapter boundary |
| **Host candidate** | `components/northstar-host/` | Explicit host policy grants and opaque private workspaces (local; not production identity) |
| **Durable vocabulary** | `components/northstar-durable-run/` | Run/Step/Event contracts, append-only history, checkpoints, leases, per-call authorization, independent verification |
| **Interop candidate** | `components/northstar-agent-interop/` | Signed attestations, narrowed handoff grants, opaque envelopes, typed receipts; runtime `interop_bridge` mints/verifies grants (local-dev labelled; live CLI backends still host-supplied) |

The agent runtime holds no model credentials for Codex and never spawns a model CLI: Codex execution is delegated to the sidecar over its Unix socket, so reasoning and policy stay in the runtime while execution and sandboxing stay in the sidecar.

## Quick start

**One-line offline demo (no API key, no network, no model SDK):**

```sh
make demo        # or: sh examples/demo/run_offline.sh
```

It runs one full governed agent loop (tool call, permission gate, ceilings, event stream, default session + checkpoint) against the scripted provider and writes an audit transcript under the demo workspace’s `.northstar/sessions/`.

**Product entry from a checkout (no pip install):**

```sh
bin/northstar --version
bin/northstar doctor --workspace .
bin/northstar code "fix the failing test" --workspace . --check "python3 -m unittest" --dry-run
bin/northstar agent --workspace . --provider scripted --scripted-text "ok" --prompt "hello"
bin/northstar resume latest --workspace . --prompt "continue" --scripted-text "ok"
bin/northstar sessions list --workspace .
bin/northstar bench                  # public governance scorecard (offline)
```

**Process kernel (separate local OS layer, no model calls):**

Design and guarantees: [docs/architecture/agent-os-kernel.zh-CN.md](docs/architecture/agent-os-kernel.zh-CN.md).

```sh
bin/northstar-kernel --root /tmp/ns-kernel submit \
  --argv '["python3","-c","print(\"hello from kernel\")"]' --cwd /tmp/ns-kernel
bin/northstar-kernel --root /tmp/ns-kernel up
bin/northstar-kernel --root /tmp/ns-kernel ps

# Optional Landlock filesystem confinement (default off; needs ABI >= 3):
# cwd writable, system runtime paths read-only, everything else denied.
# Add --seccomp for the fixed syscall denylist (x86_64/aarch64 only).
bin/northstar-kernel --root /tmp/ns-kernel submit \
  --argv '["python3","-c","print(\"confined\")"]' --cwd /tmp/ns-kernel \
  --isolation landlock --seccomp

# Optional rootless namespaces: target is PID 2 under a PID 1 init, with private /proc.
# Requires Landlock; add --seccomp to install the syscall denylist after mount setup.
bin/northstar-kernel --root /tmp/ns-kernel submit \
  --argv '["python3","-c","import os; print(os.getpid(), os.getppid())"]' \
  --cwd /tmp/ns-kernel --isolation landlock --namespaces

# Optional rootfs: /workspace is the cwd bind mount; system dirs are read-only;
# /proc and /tmp are private; the host root is not visible.
mkdir -p /tmp/ns-kernel/work
bin/northstar-kernel --root /tmp/ns-kernel submit \
  --argv '["python3","-c","import os; print(os.getcwd())"]' \
  --cwd /tmp/ns-kernel/work --isolation landlock --namespaces --rootfs

# Resident mode: watch while another terminal submits or reads status
bin/northstar-kernel --root /tmp/ns-kernel up --watch --status-interval 0.5
bin/northstar-kernel --root /tmp/ns-kernel status --json
```

**After `make install` (venv):**

```sh
.venv/bin/northstar agent --workspace . --prompt "summarise README" --dry-run
```

Governed-loop / advanced path (every default explicit):

```sh
cd components/northstar-agent-runtime
python3 -m cli run --workspace . --provider anthropic --prompt "summarise README" --dry-run
python3 -m cli plugin verify --workspace .
```

`make test` runs every component’s suite, the runtime’s TypeScript face (`sdk-ts/`, 57 tests on node ≥ 22.6 — skipped, never failed, where node is older) and the repository documentation tests (offline).

Extensions arrive as `northstar.plugin.v1` bundles under `.northstar/plugins/` with digests pinned in `plugins.lock`. A bundle may tighten a ceiling, never widen one. There is no marketplace and no remote fetch.

### Sidecar installation

Requirements:

- Linux with Python 3.10 or newer.
- A separately installed `codex` executable available to the service user.
- systemd for the supplied service unit.
- `useradd`/`groupadd` (or `adduser`/`addgroup`) for `install.sh` to create the service account.

```sh
cd components/northstar-codex-sidecar
python3 -m unittest discover -s tests -p 'test_*.py' -v
sudo ./install.sh
sudo systemctl enable --now northstar-codex-sidecar.service
```

Do not expose the Unix socket through a TCP proxy. Review scripts, service account, paths, and permissions before enabling anything.

## How the sidecar works

One JSON request per Unix-socket connection:

```json
{"request_id":"demo-1","prompt":"Reply with OK","timeout_ms":10000}
```

One bounded JSON response:

```json
{"request_id":"demo-1","status":"ok","text":"OK"}
```

Unix socket only; Codex runs with `--sandbox read-only` and `--ephemeral`; separate process group with TERM-to-KILL cleanup; structured error classes and secret redaction.

## Who it is for

Operators and developers building **local or self-hosted AI coworkers** who need a governed Agent OS: testable, auditable, disableable, resumable. It is not a hosted AI product and not a drop-in replacement for a full enterprise identity stack.

## What it is not

- It is **not yet** a complete multi-agent operating system (hosted cloud and auto-launched vendor CLI fleets remain out of scope — see the next-gen doc). OS-sandboxed `Shell` is **default-deny**; read-only tool batches can run with `--parallel-tools N`; signed handoff grants mint via `interop_bridge`; workspace memory + skill-script discovery ship under P4; `northstar bench` is the public governance scorecard.
- It is not a hosted service or a promise of production readiness.
- It is not a general host shell execution API (no unconstrained shell on the host).
- It does not by itself replace enterprise identity, isolation, or cancellation fabrics.
- It does not include Codex credentials or provide a Codex account.

## Relationship to OpenBot

Northstar is an independent, OpenBot-compatible project. It is not affiliated with or endorsed by CopilotKit, OpenBot, or their maintainers. Compatibility describes an integration target, not ownership or security equivalence.

## Security boundary

The sidecar authenticates callers through Unix permissions only. The local `northstar-host` candidate adds a separately testable host-side policy grant and opaque `0700` workspace allocation, but it is not a sandbox or production identity system. Production integrations must still provide caller identity, workspace lifecycle, cancellation propagation, observability without sensitive prompt logging, health/rollback, and a review of Codex’s own configuration.

Do not expose the Unix socket through a TCP proxy. Never commit API keys, OAuth tokens, Codex login state, private keys, production `.env` files, or user transcripts.

## Project status

Northstar is a work in progress, built piece by piece. The product entry, governed runtime, process kernel, default-deny sandboxed `Shell`, checkpoint-fork `resume`, parallel-safe tool batches, and signed handoff bridge are real; hosted cloud and turnkey vendor-CLI fleets remain out of scope. Do not treat this repository as a finished autonomous-agent platform.
## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
