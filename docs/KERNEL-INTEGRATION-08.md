# KERNEL-INTEGRATION-08 — Rust Hex shadow binding exploration

Branch: `native/kernel-x86_64-v0`  
Base: `b89e8f6a424269f25f42f2f654d4699438a3ec31` (`test: add real-path hex shadow soak`)

## Result

The viable binding route for the current repository is a **safe subprocess line protocol**, not in-process `ctypes`/C FFI.

The adapter is `tools/hex-rust-shadow`. It depends directly on `kernel/northstar-kernel-core`, constructs a Rust `HexRequest`, validates the version, constructs a Rust `HexResponse`, and returns one bounded JSON response per input line. Python invokes this persistent helper as the shadow callback behind the existing real `SidecarClient.execute_hex()` path.

No unsafe code or production kernel ABI change was introduced.

## Why direct FFI is not currently viable

The Rust core is deliberately freestanding:

```text
kernel/northstar-kernel-core/src/lib.rs: #![no_std]
kernel/northstar-kernel-core/src/lib.rs: #![deny(unsafe_code)]
```

The crate metadata reports only a Rust library target:

```text
northstar-kernel-core crate_types = ["lib"]
```

There is no `cdylib`/`staticlib` target and no `#[no_mangle] extern "C"` Hex entry point. The reproducible symbol experiment was:

```text
artifact=tools/hex-rust-shadow/target/debug/deps/libnorthstar_kernel_core-91ef91631028d2d9.rlib
nm -g "$artifact" | grep -E 'northstar_hex_contract_v1|hex_contract_v1'
SYMBOL_SEARCH_EXIT=1
```

Therefore Python cannot safely load a stable C ABI for `hex_contract` from the current kernel crate. Adding an unsafe FFI surface would change the kernel boundary and violate the current crate’s explicit safety/build design. The subprocess route keeps the kernel types isolated and makes transport failure shadow-only.

## Real shadow experiment

Test:

```text
components/northstar-agent-runtime/tests/test_rust_hex_shadow.py
```

The test first builds the helper, then sends real requests through a temporary `AF_UNIX` Sidecar responder. The primary-only baseline uses `SidecarClient.execute()`. The shadow run uses `SidecarClient.execute_hex()` with a persistent Rust helper callback. The helper calls:

```text
northstar_kernel_core::hex_contract::HexRequest::new(...)
northstar_kernel_core::hex_contract::HexResponse::success(...)
```

The helper injects a semantic mismatch every 17th shadow request. Python’s existing Hex machinery performs the comparison and appends durable alerts.

Final measured run:

```text
RUST_HEX_SHADOW_METRICS {
  "binding": "safe subprocess protocol",
  "rust_contract": "northstar-kernel-core::hex_contract::HexRequest/HexResponse",
  "real_path": "SidecarClient.execute_hex",
  "requests": 40,
  "mismatches": 3,
  "alerts": 3,
  "mismatch_rate": 0.075,
  "overhead_percent_p50": 19.139808890218923,
  "overhead_percent_p95": 30.560513235624775,
  "negative_control": {
    "injected": true,
    "caught": true,
    "primary_preserved": true
  }
}
```

Rounded summary:

| Binding/path | Real requests | Mismatches | Alerts | Mismatch rate | Overhead p50 / p95 vs primary-only |
|---|---:|---:|---:|---:|---:|
| Rust subprocess / `SidecarClient.execute_hex` | 40 | 3 | 3 | 7.5% | 19.14% / 30.56% |

The measured overhead includes persistent subprocess pipe I/O, JSON framing, Rust request/response construction, Python Hex validation, and durable alert append on mismatch. It is an exploratory local sandbox measurement, not a production performance claim.

## Functional evidence

- Real primary result remained `soak-primary` for all 40 requests, including injected mismatches.
- All 3 injected mismatches were caught by `shadow_dual_run()`.
- All 3 mismatches produced durable `HexAlertStore` alerts on `SidecarClient.execute_hex`.
- The helper was compiled from the Rust kernel-core dependency; the Python test did not mock the Rust response.

## Checks

All final checks exited 0:

```text
cargo fmt --manifest-path tools/hex-rust-shadow/Cargo.toml -- --check
cargo test --manifest-path tools/hex-rust-shadow/Cargo.toml
# 0 Rust unit tests in the helper binary; test result OK

cargo check --manifest-path tools/hex-rust-shadow/Cargo.toml
# northstar-kernel-core and adapter checked successfully

PYTHONPATH=.:../northstar-kernel:/tmp/northstar-native-integration python3 -m unittest tests.test_rust_hex_shadow -q
# 1 passed, 0 failed

PYTHONPATH=.:../northstar-kernel python3 -m unittest tests.test_hex_invocation_paths -q
# 3 passed, 0 failed

PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s ../northstar-kernel/tests -p 'test_hex_contract.py' -q
# 7 passed, 0 failed

python3 -m py_compile tests/test_rust_hex_shadow.py
git diff --check
# both passed
```

## Files added

- `tools/hex-rust-shadow/Cargo.toml`
- `tools/hex-rust-shadow/src/main.rs`
- `components/northstar-agent-runtime/tests/test_rust_hex_shadow.py`
- `docs/KERNEL-INTEGRATION-08.md`
