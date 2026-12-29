# KERNEL-INTEGRATION-16 — ATA diagnostics harness contract

Branch: `native/kernel-x86_64-v0`
Base: `7059b1239e482a7bf06ff85d7f4b3f8d7239ac6c` (`feat: record ATA timeout poll count`)

## Scope and constraints

This slice strengthens the real ATA PIO QEMU harness as an integration-validation checkpoint. It does not change kernel production code, ATA timing, poll budgets, retries, syscall/ABI behavior, or the unresolved FAT16 timeout root cause.

Whole-branch merge remains denied and `main` remains unchanged.

## Harness contract

`run-ata-pio-qemu.sh` now:

- rejects any successful phase whose serial stream contains `NORTHSTAR_ATA_ERROR ... reason=timeout`;
- requires the device-error phase to preserve the exact status and error-register fields;
- emits a machine-readable summary marker only after all four phases pass:

```text
NORTHSTAR_ATA_DIAGNOSTICS_OK successful_phases_timeout_errors=0 device_error_status=1 device_error_register=1
```

This proves the passing QEMU matrix has no false timeout classification and that the device-error evidence retains both status and error register fields. It does not exercise a real timeout branch; that still requires a genuine CI or hardware/controller failure log.

## Verification

```text
sh -n kernel/northstar-kernel-x86_64/tests/run-ata-pio-qemu.sh
# passed

NORTHSTAR_QEMU_TIMEOUT=90s sh kernel/northstar-kernel-x86_64/tests/run-ata-pio-qemu.sh
# exit 0
```

Real QEMU phases passed:

- write;
- verify/cold-restart;
- no-device;
- device-error with `status=0x0000000000000041` and `error=0x0000000000000004`.

The final marker was present exactly as required. No timeout diagnostic, `NORTHSTAR_KERNEL_FAIL`, `NORTHSTAR_KERNEL_PANIC`, or `NORTHSTAR_ATA_TEST_FAIL` was present.

```text
git diff --check
# passed
```

## Files changed

- `kernel/northstar-kernel-x86_64/tests/run-ata-pio-qemu.sh`
- `docs/KERNEL-INTEGRATION-16.md`

## Raw log

- `/tmp/northstar-slice16-ata-qemu.log`
