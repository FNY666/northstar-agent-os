# Findings Detail

The authoritative structured records are in `findings.json`; this file is a target-neutral index.

| Verdict | Severity | Fingerprint | Validation basis |
|---|---:|---|---|
| confirmed | high | audit-cli-pubkey-does-not-require-signatures | Direct CLI reproduction; source trace in findings.json |
| confirmed | high | mcp-server-identity-not-bound-to-executable-or-process | Different executable/process with identical tool surface reconnects |
| confirmed | high | northstar/plugin-hook-path-mode-toctou | Deterministic replacement between hash and exec |
| confirmed | high | session-lease-path-replacement-bypasses-live-flock | Live holder plus replacement inode contender acquisition |
| confirmed | high | northstar/skill-script-integrity-shell-expansion-bypass | Variable/glob expansion reaches modified pinned script |
| confirmed | high | budget-cap-config-vs-injected-meter | Injected wider Budget controls reservation/exhaustion |
| confirmed | medium | provider-sdk-retries-compose-with-runtime-retry-policy | 3 runtime attempts × 3 SDK attempts reproduced |
| confirmed | informational | os-sandbox-auto-process-host-filesystem | Documented process fallback with explicit isolation label |
| rejected | n/a | permission-engine-signed-receipt-verifies-signature-only-no-current-call-binding | Durable gateway current-call binding disproves end-to-end replay |

Each confirmed record includes source trace, evidence, conditions, bounded reproduction, severity, confidence, and remediation strategy. No `needs_validation` verdict was emitted.
