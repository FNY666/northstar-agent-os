# KERNEL-INTEGRATION-09 — Rust shadow overhead evaluation and Egress expansion

Branch: `native/kernel-x86_64-v0`  
Base: `a9cc567bb7d9a1d21917a09bcc1ef5ce92eb20f2` (`feat: prototype rust hex shadow subprocess`)

## Outcome

This slice evaluated a compact fixed-field response protocol and expanded the Rust kernel Hex shadow to the real Egress path.

The compact protocol was implemented safely, but the 300-request paired measurement did **not** demonstrate an overhead reduction in this sandbox. It is retained as an optional protocol mode but is not claimed as an optimization win. The higher-value integration result is successful Rust Hex shadow coverage on `EgressClient.request_hex()` with durable mismatch alerts and unchanged primary results.

Whole-branch merge remains denied and the big integration remains on hold.

## Compact protocol evaluation

The Rust helper now supports `--compact`, returning only `request_id<TAB>text` for the Sidecar semantic result. Python reconstructs the already validated semantic result without decoding the Rust response JSON. The Hex input envelope and Rust `HexRequest`/`HexResponse` construction remain unchanged.

The final paired benchmark used **300 real AF_UNIX requests per mode** for Sidecar, with a mismatch injected every 17th request (18 mismatches per mode). Both modes caught all mismatches, produced all durable alerts, and preserved every primary result.

```text
RUST_HEX_SHADOW_OPTIMIZATION {
  "requests_per_mode": 300,
  "mismatches_per_mode": 18,
  "alerts_per_mode": 18,
  "mismatch_rate": 0.06,
  "before_json": {
    "overhead_percent_p50": 20.559422629280917,
    "overhead_percent_p95": 71.92699793716511
  },
  "after_compact": {
    "overhead_percent_p50": 21.364647073962995,
    "overhead_percent_p95": 65.9138136609565
  },
  "negative_control": {
    "injected": true,
    "json_caught": true,
    "compact_caught": true,
    "egress_caught": true,
    "primary_preserved": true
  }
}
```

Compared with the same-run JSON mode, compact mode was **3.92% higher at p50** and **8.36% lower at p95**. This is not a reliable overall optimization win; no blanket performance improvement is claimed. The Slice 8 independent baseline was 19.14% / 30.56% p50/p95, showing expected sandbox timing variation.

## Next real integration path: Egress

The same Rust subprocess helper supports an Egress response shape via `--egress`. The test runs:

1. 300 primary-only requests through a real temporary Egress AF_UNIX responder.
2. 300 `EgressClient.request_hex()` requests through the same real socket shape.
3. Rust `HexRequest`/`HexResponse` construction in the persistent shadow process.
4. HTTP status mismatch injection every 17th request (`201` shadow versus `200` primary).
5. Durable alert verification and primary HTTP 200 preservation.

Measured Egress result:

| Path | Requests | Mismatches | Alerts | Mismatch rate | Shadow overhead p50 / p95 |
|---|---:|---:|---:|---:|---:|
| Rust subprocess / `EgressClient.request_hex` | 300 | 18 | 18 | 6.0% | 107.25% / 322.59% |

The high Egress percentage is expected in this local fixture because its primary-only baseline is very short; the fixed subprocess and Hex comparison cost is therefore large relative to the baseline. It is a regression measurement, not a production SLO claim.

## Functional evidence

- Real Sidecar primary results remained `soak-primary` in JSON and compact modes.
- Real Egress primary results remained HTTP 200 for all requests, including injected mismatches.
- Sidecar JSON mode: 18/18 mismatches caught and 18/18 alerts persisted.
- Sidecar compact mode: 18/18 mismatches caught and 18/18 alerts persisted.
- Egress Rust shadow mode: 18/18 mismatches caught and 18/18 alerts persisted.
- Every alert was attributed to the expected real path.

## Checks

All final checks passed:

```text
cargo fmt --manifest-path tools/hex-rust-shadow/Cargo.toml -- --check
cargo test --manifest-path tools/hex-rust-shadow/Cargo.toml
cargo check --manifest-path tools/hex-rust-shadow/Cargo.toml
# all exit 0; helper test result OK

PYTHONPATH=.:../northstar-kernel:/tmp/northstar-native-integration python3 -m unittest tests.test_rust_hex_shadow -v
# 1 passed, 0 failed; 900 real requests exercised

PYTHONPATH=.:../northstar-kernel python3 -m unittest tests.test_hex_invocation_paths -q
# 3 passed, 0 failed

PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s ../northstar-kernel/tests -p 'test_hex_contract.py' -q
# 7 passed, 0 failed

python3 -m py_compile tests/test_rust_hex_shadow.py
git diff --check
# both passed
```

## Files changed

- `tools/hex-rust-shadow/src/main.rs`
- `components/northstar-agent-runtime/tests/test_rust_hex_shadow.py`
- `docs/KERNEL-INTEGRATION-09.md`
