# Continuous fuzzing (ClusterFuzzLite)

Target: `fuzz/fuzz_run_contract.py` — Northstar's untrusted-input parsers
`decode_run_request` (run-contract JSON line) and `iter_ndjson` (audit
NDJSON feed). Seed corpus: `fuzz/corpus/`.

## Budget

Shortest verifiable setting, per run: **60 seconds of fuzzing**
(`run-seconds: 60` in `.github/workflows/clusterfuzzlite.yml`), whole
job hard-capped at 10 minutes. Triggered on push / pull request when
the run-contract component, `fuzz/`, `.clusterfuzzlite/` or the
workflow itself changes (code-change mode).

## Crash retention and de-duplication

- A crash fails the CI job; ClusterFuzzLite uploads the crashing input
  as a workflow artifact, so the exact bytes stay reproducible.
- Before filing anything, reproduce locally:
  `python3 fuzz/fuzz_run_contract.py --standalone 60` for a bounded
  mutation run, or feed the saved input to `test_one_input` directly.
- De-duplicate by crash signature (exception type + top frame in
  product code + minimized input hash): one issue per signature;
  repeat occurrences update the existing issue instead of opening a
  new one. Keep the minimized input attached to that issue.
- A green run only means "no crash found in this run's coverage and
  time budget" — never "no defects exist".

This adds test entry points, seeds and CI configuration only; it does
not change Northstar product behaviour and claims no external audit
approval.
