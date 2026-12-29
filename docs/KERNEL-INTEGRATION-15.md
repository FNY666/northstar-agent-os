# KERNEL-INTEGRATION-15 — ATA timeout poll-count observability

Branch: `native/kernel-x86_64-v0`
Base: `b7f7ed81a5aa5c1b5ebe3aa202cf904ecba68409` (`feat: retain ATA timeout error diagnostics`)

## Scope and constraints

This slice completes another diagnostic part of the unresolved intermittent FAT16 `DeviceWrite ata=timeout` investigation. It does **not** claim to fix the timeout root cause, change the poll budget, add retries, alter ATA command ordering, change the syscall/ABI surface, merge the branch, or modify `main`.

## Implementation

`AtaError::Timeout` now also records `polls`, the bounded poll count consumed before returning timeout. FAT16 timeout diagnostics include `polls` alongside `phase`, `last_status`, and `last_error`.

The value is the existing `MAX_STATUS_POLLS`; no new loop, delay, retry, or timeout policy was introduced.

Host tests additionally prove:

- a timeout samples the error register exactly once after the poll budget is exhausted;
- a device error samples the error register exactly once on the device-error path and does not perform timeout sampling.

## Verification

### Host and bare-metal checks

```text
sh kernel/northstar-kernel-x86_64/tests/run-ata-pio-tests.sh
# 10 passed, 0 failed

RUSTFLAGS='-Dwarnings' cargo check --target x86_64-unknown-none
# passed

git diff --check
# passed

No remaining AtaError::Timeout(...) tuple constructions
# passed
```

### Real ATA PIO QEMU

```text
NORTHSTAR_QEMU_TIMEOUT=90s sh kernel/northstar-kernel-x86_64/tests/run-ata-pio-qemu.sh
# exit 0
```

Write, verify/cold-restart, no-device, and device-error phases all passed with the expected `NORTHSTAR_ATA_PIO_TEST_OK` markers.

### Real FAT16 user ABI regression

```text
NORTHSTAR_QEMU_TIMEOUT=90s sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
# exit 0
```

The first boot reported `NORTHSTAR_FS_USER_WRITE_OK`; the cold reboot reported `NORTHSTAR_FS_COLD_BOOT_READBACK_OK`; both boot phases reported `NORTHSTAR_FAT16_USER_ABI_OK`. No `DeviceWrite`, `ata=timeout`, `NORTHSTAR_KERNEL_FAIL`, or `NORTHSTAR_KERNEL_PANIC` appeared.

This is a local regression result only. It does not disprove the intermittent CI failure and does not claim that its root cause is fixed.

## Files changed

- `kernel/northstar-kernel-x86_64/src/ata_pio.rs`
- `kernel/northstar-kernel-x86_64/src/main.rs`
- `kernel/northstar-kernel-x86_64/tests/ata_pio_tests.rs`
- `docs/KERNEL-INTEGRATION-15.md`

## Raw logs

- `/tmp/northstar-slice15-ata-qemu.log`
- `/tmp/northstar-slice15-ata-qemu.exit`
- `/tmp/northstar-slice15-fat16-user-abi.log`
- `/tmp/northstar-slice15-fat16-user-abi.exit`
