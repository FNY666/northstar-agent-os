# KERNEL-INTEGRATION-07 — long-running real-path shadow soak

Branch: `native/kernel-x86_64-v0`  
Base: `e584dfcdbfdff9e4ffaa281d727ab342f6edf62f` (`feat: publish hex supervision status surface`)

## Scope

This slice performs a sustained dual-run soak on the already wired real AF_UNIX paths. Whole-branch merge remains denied and the big integration remains on hold. The soak compares each dual-run invocation with a paired primary-only invocation, records durable mismatch alerts, and exercises an injected-mismatch negative control.

## Method

The reproducible test is `components/northstar-agent-runtime/tests/test_hex_soak.py`.

- 500 primary-only and 500 dual-run requests were sent through each real path, for **1,000 total requests** and **500 requests per path per mode**.
- Paths:
  - `SidecarClient.execute_hex`
  - `EgressClient.request_hex`
- Each request used a real temporary `AF_UNIX` socket responder and a real client round trip.
- The primary-only baseline used the same client transport without invoking the shadow path.
- The dual-run shadow returned an intentionally divergent semantic result every 37th request (`index % 37 == 0`).
- The primary result was asserted unchanged for every injected mismatch.
- Per-request overhead is paired against the corresponding primary-only elapsed time:

  `100 * (dual_elapsed - primary_elapsed) / primary_elapsed`

- Alert latency is measured from the start of a mismatching real invocation until `HexAlertStore` has appended the alert and the client returns. It is an end-to-end upper bound for synchronous alert availability, not a background queue latency.

## Measured result

Command:

```text
PYTHONPATH=.:../northstar-kernel python3 -m unittest tests.test_hex_soak -v
```

Exit code: **0**. Test result: **1 passed, 0 failed**. Runtime: **1.226 seconds**.

The test emitted:

```text
HEX_SOAK_METRICS {
  "total_requests": 1000,
  "total_mismatches": 28,
  "total_alerts": 28,
  "mismatch_rate": 0.028,
  "injected_mismatch_every": 37,
  "sidecar": {
    "requests": 500,
    "mismatches": 14,
    "alerts": 14,
    "alert_latency_ms_p50": 1.5343969862442464,
    "alert_latency_ms_p95": 1.5961220196913928,
    "overhead_percent_p50": 7.861859884750455,
    "overhead_percent_p95": 14.47989224280106
  },
  "egress": {
    "requests": 500,
    "mismatches": 14,
    "alerts": 14,
    "alert_latency_ms_p50": 0.6660770159214735,
    "alert_latency_ms_p95": 0.7591449830215424,
    "overhead_percent_p50": 71.23524670849008,
    "overhead_percent_p95": 114.93826199832347
  }
}
```

Rounded operational summary:

| Real path | Requests | Mismatches | Alerts | Mismatch rate | Alert latency p50 / p95 | Overhead p50 / p95 vs primary-only |
|---|---:|---:|---:|---:|---:|---:|
| `SidecarClient.execute_hex` | 500 | 14 | 14 | 2.8% | 1.534 / 1.596 ms | 7.86% / 14.48% |
| `EgressClient.request_hex` | 500 | 14 | 14 | 2.8% | 0.666 / 0.759 ms | 71.24% / 114.94% |
| **Total** | **1,000** | **28** | **28** | **2.8%** | per-path above | per-path above |

The Egress overhead is higher in this local Unix-socket measurement because its primary request path has a smaller baseline, so fixed shadow/alert work is a larger percentage. These are sandbox measurements for regression comparison, not production capacity or SLO claims.

## Negative control

The injected mismatch control passed:

```text
injected = true
caught = true
primary_preserved = true
```

All 28 injected semantic mismatches were caught, all 28 produced durable open alerts, and all primary results remained the expected primary values (`soak-primary` / HTTP 200). No mismatch was silently lost.

## Regression checks

The following checks were run successfully for this slice:

```text
PYTHONPATH=.:../northstar-kernel python3 -m unittest tests.test_hex_soak -v
# 1 passed, 0 failed; exit 0

PYTHONPATH=.:../northstar-kernel python3 -m unittest tests.test_hex_invocation_paths -q
# 3 passed, 0 failed; exit 0

PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s tests -p 'test_sidecar_client.py' -q
# 42 passed, 0 failed; exit 0

PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s tests -p 'test_egress_client.py' -q
# 15 passed, 0 failed; exit 0

PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s ../northstar-kernel/tests -p 'test_hex_contract.py' -q
# 7 passed, 0 failed; exit 0

python3 -m py_compile tests/test_hex_soak.py
git diff --check
# both exit 0
```

The full runtime suite baseline from the Slice 6 final tree remains **19,792 passed, 0 failed, 25 skipped**; this slice adds one focused soak test and does not alter runtime production code.

## Files added

- `components/northstar-agent-runtime/tests/test_hex_soak.py`
- `docs/KERNEL-INTEGRATION-07.md`
