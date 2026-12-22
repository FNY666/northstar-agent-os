# Reconnaissance — security-audit-2026-12-22-1bb7b20a

- Target ref: `1bb7b20af583389debeed5154b3e27271a673c2a`
- Branch: `native/kernel-x86_64-v0`
- Commit: `test: cover repeated deleted child cleanup`
- Worktree: clean at reconnaissance.
- Profile: standard; budget: 20 agent invocations.
- Execution: sandboxed source and local checks only; no live providers, shared sessions, production identities, or user data.
- Trust boundaries: B1 agent→permission gate; B2 gate→host callback; B3 tool→effect; B4 MCP server→client; B5 skill→loader; B6 session→lease holder; B7 provider→retry policy; B8 plugin→host; B9 audit writer→verifier.
- Scope: 10 canonical units carried forward from the historical quick ledger, re-run against the fixed current ref; historical findings are not accepted without fresh source trace and validation.
- Local paths mapped: `components/northstar-agent-runtime`, `components/northstar-durable-run`, `components/northstar-host`, `components/northstar-run-contract`, `components/northstar-run-evidence`, `skills/security-audit`; local test suites under each component.
- Kernel lifecycle work is recorded in git history but is not silently substituted for the standard security-audit units; it remains in scope only where a unit's source boundary directly covers it.

## Unit plan

The initial ledger contains 10 lexicographically sorted units. Each hunter must return structured candidate records with fingerprint, boundary, trace, and evidence; prose-only output is invalid.
