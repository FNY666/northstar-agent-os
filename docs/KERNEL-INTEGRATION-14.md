# KERNEL-INTEGRATION-14 — ATA timeout error-register observability

Branch: `native/kernel-x86_64-v0`
Base: `1d7d56947b4f11de90a699e000c0b8a1210b0dc4` (`feat: retain ATA timeout status diagnostics`)

## Scope and constraints

This slice continues diagnostic hardening for the unresolved intermittent FAT16 `DeviceWrite ata=timeout` report. It does **not** claim to fix the timeout root cause, change the bounded poll budget, add retries, change ATA command ordering, alter the syscall/ABI surface, merge the branch, or modify `main`.

## Implementation

`AtaError::Timeout` now retains:

- `phase`: the existing wait phase;
- `last_status`: the last ATA status byte observed during the bounded poll loop;
- `last_error`: one final read of the ATA error register after the poll budget expires.

FAT16 serial timeout diagnostics now include `phase`, `last_status`, and `last_error` in both operation-failure and device-unavailable paths. The extra error-register read occurs only after timeout and does not alter the existing timeout classification or retry behavior.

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

All four phases passed:

- write: range rejection, multi-sector transfer, write/read and flush;
- verify: cold-restart persistence;
- no-device: bounded absent-device detection;
- device-error: invalid-command error detection.

All expected `NORTHSTAR_ATA_PIO_TEST_OK` markers were present and no kernel failure marker appeared.

### Real FAT16 user ABI regression

```text
NORTHSTAR_QEMU_TIMEOUT=90s sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
# exit 0
```

Both boot phases reported `NORTHSTAR_ATA_DEVICE_READY`; the first boot reported `NORTHSTAR_FS_USER_WRITE_OK`; the cold reboot reported `NORTHSTAR_FS_COLD_BOOT_READBACK_OK`; both reported `NORTHSTAR_FAT16_USER_ABI_OK`. No `DeviceWrite`, `ata=timeout`, `NORTHSTAR_KERNEL_FAIL`, or `NORTHSTAR_KERNEL_PANIC` appeared.

This is a regression result only. It does not disprove the intermittent CI failure and does not claim its root cause is fixed.

## Files changed

- `kernel/northstar-kernel-x86_64/src/ata_pio.rs`
- `kernel/northstar-kernel-x86_64/src/main.rs`
- `kernel/northstar-kernel-x86_64/tests/ata_pio_tests.rs`
- `docs/KERNEL-INTEGRATION-14.md`

## Raw logs

- `/tmp/northstar-slice14-ata-qemu.log`
- `/tmp/northstar-slice14-ata-qemu.exit`
- `/tmp/northstar-slice14-fat16-user-abi.log`
- `/tmp/northstar-slice14-fat16-user-abi.exit`
