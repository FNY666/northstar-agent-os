# KERNEL-INTEGRATION-13 — ATA timeout observability

Branch: `native/kernel-x86_64-v0`
Base: `615ba9e018f69352e04fae987bbd29464fa860f8` (`feat: harden hex supervision readout contract`)

## Scope and constraints

This slice improves diagnostic evidence for the unresolved intermittent FAT16 `DeviceWrite ata=timeout` report. It does **not** claim to fix the timeout, change the poll budget, add retries, alter ATA command sequencing, or change the syscall/ABI surface.

Whole-branch merge remains denied, `main` is unchanged, and the big integration remains on hold.

## Implementation

`AtaError::Timeout` now retains both:

- the existing `WaitPhase`;
- the last ATA status byte observed before the bounded poll budget expired.

FAT16 serial diagnostics now include `phase` and `last_status` for timeout failures in both the probe/unavailable path and operation failure path. Existing `as_str()` classification remains `timeout`; device error and device fault classifications are unchanged. The timeout poll budget remains `MAX_STATUS_POLLS` and no retry loop was added.

## Verification evidence

### Host and static checks

All of the following passed:

```text
sh kernel/northstar-kernel-x86_64/tests/run-ata-pio-tests.sh
# 10 passed, 0 failed

RUSTFLAGS='-Dwarnings' cargo check --target x86_64-unknown-none
# finished successfully

git diff --check
# passed

No remaining AtaError::Timeout(...) tuple constructions
# passed; all call sites use the new struct variant
```

`cargo fmt --check` was also attempted. It reports pre-existing formatting differences outside this slice, including `fat16.rs`, `host_wait.rs`, and existing lifecycle-test sections in `main.rs`, in addition to formatter preferences for unrelated baseline lines. No whole-tree formatting was applied, so unrelated files were not changed.

### Real QEMU ATA PIO suite

Command:

```text
NORTHSTAR_QEMU_TIMEOUT=90s sh kernel/northstar-kernel-x86_64/tests/run-ata-pio-qemu.sh
```

Exit code: `0`. The real suite passed all four phases:

- write: device ready, range rejection, multi-sector transfer, write/read and flush;
- verify: cold-restart persistence;
- no_device: bounded absent-device detection;
- device_error: invalid-command device error detection.

The complete evidence includes `NORTHSTAR_ATA_PIO_TEST_OK` for all four phases and no kernel failure markers.

### Real FAT16 user ABI regression

Command:

```text
NORTHSTAR_QEMU_TIMEOUT=90s sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

Exit code: `0`. Both first boot and cold-reboot serial streams reported `NORTHSTAR_ATA_DEVICE_READY`, `NORTHSTAR_FS_USER_WRITE_OK`, `NORTHSTAR_FS_COLD_BOOT_READBACK_OK`, and `NORTHSTAR_FAT16_USER_ABI_OK`. No `DeviceWrite`, `ata=timeout`, `NORTHSTAR_KERNEL_FAIL`, or `NORTHSTAR_KERNEL_PANIC` appeared.

This is a regression result only. It does not disprove the intermittent CI failure and does not claim the root cause is fixed.

## Files changed

- `kernel/northstar-kernel-x86_64/src/ata_pio.rs`
- `kernel/northstar-kernel-x86_64/src/main.rs`
- `kernel/northstar-kernel-x86_64/tests/ata_pio_tests.rs`
- `docs/KERNEL-INTEGRATION-13.md`

## Preserved raw logs

- `/tmp/northstar-slice13-ata-qemu.log` — real ATA PIO suite
- `/tmp/northstar-slice13-ata-qemu.exit` — ATA suite exit code
- `/tmp/northstar-slice13-fat16-user-abi.log` — real FAT16 user ABI regression
- `/tmp/northstar-slice13-fat16-user-abi.exit` — FAT16 regression exit code
