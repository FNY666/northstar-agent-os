# Budget and Checks

- Profile: standard
- Agent budget recorded: 20
- Hunting: 10 independent units, 10/10 complete
- Candidate validation: 8 initial candidates plus 1 separately validated sandbox candidate
- Independent record verification: 1 fresh reviewer, pass
- Local-only policy: pass; no live providers or production identities

Checks recorded:

- Focused unit suites from hunters: all reported passing bounded suites; details are in `coverage-ledger.json` and `hunting-wave-1.json`.
- Custom findings schema validator: pass, 9 records.
- Coverage ledger invariant validator: pass, 10 units, unique sorted IDs.
- `git diff --check`: pass.
- Independent record verifier: pass, no discrepancies.
