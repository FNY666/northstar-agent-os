# Northstar AgentOS Security Audit Report

## Scope and method

This is a `standard` full security audit of `northstar-agent-os` at commit `1bb7b20af583389debeed5154b3e27271a673c2a` on `native/kernel-x86_64-v0`. The run used six stages: reconnaissance, coverage-led hunting, independent candidate validation, structured output, independent record verification, and target-neutral reporting. Historical quick-audit artifacts were used only as prior-status context.

All checks were local and sandboxed. No live provider, production identity, shared session, or user data was used. The ledger covers 10 lexicographically sorted units across consent, approval binding, audit chain, MCP client, plugin loading, provider retry, session lease, skill scripts, budget, and OS sandbox boundaries.

## Coverage

- Units: 10/10 completed.
- Candidate-producing units: 9, including the OS-sandbox downgrade candidate.
- Freshly validated findings: 9 records.
- Confirmed: 8.
- Rejected: 1.
- Needs validation: 0.
- The approval-replay unit's hunting result was rejected by fresh validation because the durable execution gateway binds current run, actor, workspace, tool, resource, argument digest, and idempotency claims.

## Confirmed findings

1. **High — audit CLI accepts unsigned feeds with `--pubkey`** (`audit-cli-pubkey-does-not-require-signatures`).
2. **High — MCP server identity is not bound to executable/process identity** (`mcp-server-identity-not-bound-to-executable-or-process`).
3. **High — path-mode plugin hooks have a digest-check-to-exec TOCTOU** (`northstar/plugin-hook-path-mode-toctou`).
4. **High — session lease pathname replacement bypasses the live flock** (`session-lease-path-replacement-bypasses-live-flock`).
5. **High — shell variable/glob expansion bypasses pinned skill-script digest checks** (`northstar/skill-script-integrity-shell-expansion-bypass`).
6. **High — injected Budget can widen the configured runtime ceiling** (`budget-cap-config-vs-injected-meter`).
7. **Medium — provider SDK retries multiply the runtime retry budget** (`provider-sdk-retries-compose-with-runtime-retry-policy`).
8. **Informational — `backend=auto` can downgrade to process isolation** (`os-sandbox-auto-process-host-filesystem`). The downgrade is explicitly labeled and documented as non-OS isolation; this record is not claiming a hidden sandbox escape.

## Rejected candidate

- `permission-engine-signed-receipt-verifies-signature-only-no-current-call-binding`: rejected. Fresh validation traced the complete durable execution path and its current-call binding checks.

## Limitations

This audit is source- and local-test-based. It does not claim physical-memory/DMA tamper resistance, true SMP/跨 CPU concurrency, cryptographic strength beyond the implementation's documented primitives, or live-provider behavior. No production code was changed by this audit. Remediation strategies are recorded in `findings.json`; implementation is outside this audit run.

## Verification

- Findings custom schema check: pass, 9 records (8 confirmed, 1 rejected).
- Ledger invariant check: pass, 10 unique sorted units.
- `git diff --check`: pass.
- Independent record verifier: pass, 9 findings and 10 units, no discrepancies.
- `jsonschema` Python package was unavailable; a temporary external validator checked the schema branch fields, trace/evidence structure, fingerprint grammar, verdict exclusivity, and ledger invariants.
