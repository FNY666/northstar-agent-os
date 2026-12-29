# KERNEL-INTEGRATION-18 — enforce ATA deadline during BSY waits

Branch: `native/kernel-x86_64-v0`
Base: `848fd55d0c50f5ee19d4c882fb4b1aa7ee04ade3`

## Scope

This slice fixes a real timeout-semantics defect in the PIT-backed ATA deadline added by slice 17. The previous implementation checked the monotonic deadline only after the `STATUS_BSY` branch. A controller that remained permanently busy therefore executed `spin_loop(); continue` forever until the legacy poll budget, bypassing the intended PIT deadline.

The fix checks the same 3,000-PIT-tick deadline inside the BSY path before continuing. It preserves the existing timeout classification and diagnostics (`phase`, `last_status`, `last_error`, `polls`), does not change syscall or filesystem ABI, and does not add a second timeout mechanism.

This is a root-cause/semantic fix, not a diagnostic-only or harness-only slice.

## Verification

### Host and compile checks

```text
sh kernel/northstar-kernel-x86_64/tests/run-ata-pio-tests.sh
# 10 passed, 0 failed; exit 0

(cd kernel/northstar-kernel-x86_64 && \
 RUSTFLAGS='-Dwarnings' cargo check --target x86_64-unknown-none)
# exit 0

git diff --check
# exit 0
```

The host suite retained coverage for busy-then-ready, device error/fault precedence, no-device, and poll-budget timeout behavior.

### Focused real QEMU

```text
NORTHSTAR_QEMU_TIMEOUT=90s \
  sh kernel/northstar-kernel-x86_64/tests/run-ata-pio-qemu.sh
# exit 0

NORTHSTAR_QEMU_TIMEOUT=90s \
  sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
# exit 0

NORTHSTAR_QEMU_TIMEOUT=90s \
  sh kernel/northstar-kernel-x86_64/tests/run-timer-preemption-qemu.sh
# exit 0
```

Observed markers include:

```text
NORTHSTAR_ATA_WRITE_READ_OK lba=42 sectors=32768 pio_words=256 flush_cache=1 verified=1
NORTHSTAR_ATA_PERSISTENCE_OK phase=cold_restart lba=42 read_only=1 data_match=1
NORTHSTAR_ATA_NO_DEVICE_OK probe=bounded_absent_status
NORTHSTAR_ATA_DEVICE_ERROR_OK reason=invalid_command status=0x0000000000000041 error=0x0000000000000004 command_rejected=1
NORTHSTAR_ATA_DIAGNOSTICS_OK successful_phases_timeout_errors=0 device_error_status=1 device_error_register=1
NORTHSTAR_FS_USER_WRITE_OK task=2 create=exclusive append=1 readonly_denied=1 user_copy_before_io=1
NORTHSTAR_FS_COLD_BOOT_READBACK_OK task=2 file=NEW.TXT exact=1
NORTHSTAR_TIMER_SCHEDULER_EVIDENCE ticks=72 timer_preemptions=54 core_preemptions=54
NORTHSTAR_TIMER_PREEMPTION_OK
```

### Full native acceptance

```text
NORTHSTAR_NATIVE_TEST_TIMEOUT=180 NORTHSTAR_QEMU_TIMEOUT=90s \
  bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
# exit 0
# Native acceptance summary: 33 passed, 0 failed, 10 host suites + core, 22 QEMU scenarios
```

The full suite passed all existing ATA, FAT16, scheduler, process, fault, memory, BIOS, capability, and audit QEMU scenarios.

## Boundaries

The code path that was previously able to bypass the PIT deadline for a permanently-BSY controller is now bounded by the deadline in native x86_64 builds. The existing poll budget remains a fallback if no PIT progress occurs.

The historical intermittent FAT16 CI timeout has still not been reproduced as a permanent-BSY trace, so this slice does not claim that every historical CI timeout cause has been eliminated. It proves the specific BSY deadline bypass is closed and that all current local native scenarios remain green. Hardware-controller behavior, true SMP, DMA, and asynchronous block-I/O completion remain outside this slice.

## Raw logs

- `/tmp/northstar-slice18-ata-pio.log`
- `/tmp/northstar-slice18-fat16-user-abi.log`
- `/tmp/northstar-slice18-timer-preemption.log`
- `/tmp/northstar-slice18-native-suite.log`
- `/tmp/northstar-slice18-ata-host.log`
- `/tmp/northstar-slice18-cargo.log`
