# KERNEL-INTEGRATION-19 — advance PIT deadlines while ATA holds the command lock

Branch: `native/kernel-x86_64-v0`
Base: `13b3d228177b4b406ff0a6eae370a7762d4c873b`

## Scope

This slice closes a deeper real defect in the PIT-backed ATA deadline. `InterruptSpinGuard` masks interrupts with `cli` for the entire ATA command. The previous `host_wait::yield_to_host()` refused to yield when IF was already clear, so PIT IRQ0 could not be delivered while ATA was polling. In that state the monotonic tick did not advance and the deadline could remain ineffective during the actual ATA wait.

The fix adds a dedicated `yield_to_host_masked()` path. It temporarily unmasks only PIC IRQ0, enables interrupts for `sti; hlt`, marks the host-wait interval as active, and restores the PIC masks with IF cleared before returning. The existing timer handler sees the host-wait state and never reschedules while the ATA command lock is held. It only advances `OBSERVED_TIMER_TICKS`, allowing the ATA deadline to progress safely.

The ATA PIO test and FAT16 boot modes now install/enable the PIT gate needed by this path. CPL0 IRQ0 routing is limited to idle mode or explicit ATA/FAT16 builds. A root CPL0 tick during an ATA/FAT16 host wait only advances the tick and returns; CPL3 timer-preemption remains unchanged.

This is a root-cause fix for deadline progress under the real ATA locking/interruption model, not a diagnostic-only slice.

## Verification

### Host and compile gates

```text
sh kernel/northstar-kernel-x86_64/tests/run-ata-pio-tests.sh
# 10 passed, 0 failed; exit 0

(cd kernel/northstar-kernel-x86_64 && \
 RUSTFLAGS='-Dwarnings' cargo check --target x86_64-unknown-none)
# exit 0

bash -n kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
# exit 0

sh -n kernel/northstar-kernel-x86_64/tests/run-ata-pio-qemu.sh
# exit 0

git diff --check
# exit 0
```

### Real QEMU evidence

```text
NORTHSTAR_QEMU_TIMEOUT=90s \
  sh kernel/northstar-kernel-x86_64/tests/run-ata-pio-qemu.sh
# exit 0
```

The ATA scenario emitted a real PIT tick while the root ATA path was active and completed all four phases:

```text
NORTHSTAR_TIMER_READY hz=100 vector=32
NORTHSTAR_TIMER_TICK count=1 current=1
NORTHSTAR_ATA_WRITE_READ_OK lba=42 sectors=32768 pio_words=256 flush_cache=1 verified=1
NORTHSTAR_ATA_PERSISTENCE_OK phase=cold_restart lba=42 read_only=1 data_match=1
NORTHSTAR_ATA_NO_DEVICE_OK probe=bounded_absent_status
NORTHSTAR_ATA_DEVICE_ERROR_OK reason=invalid_command status=0x0000000000000041 error=0x0000000000000004 command_rejected=1
NORTHSTAR_ATA_DIAGNOSTICS_OK successful_phases_timeout_errors=0 device_error_status=1 device_error_register=1
```

```text
NORTHSTAR_QEMU_TIMEOUT=90s \
  sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
# exit 0
```

Markers:

```text
NORTHSTAR_FS_USER_WRITE_OK task=2 create=exclusive append=1 readonly_denied=1 user_copy_before_io=1
NORTHSTAR_FS_COLD_BOOT_READBACK_OK task=2 file=NEW.TXT exact=1
NORTHSTAR_FAT16_USER_ABI_OK ...
```

```text
NORTHSTAR_QEMU_TIMEOUT=90s \
  sh kernel/northstar-kernel-x86_64/tests/run-timer-preemption-qemu.sh
# exit 0
```

Marker:

```text
NORTHSTAR_TIMER_SCHEDULER_EVIDENCE ticks=70 timer_preemptions=54 core_preemptions=54
NORTHSTAR_TIMER_PREEMPTION_OK
```

### Full native acceptance

```text
NORTHSTAR_NATIVE_TEST_TIMEOUT=180 NORTHSTAR_QEMU_TIMEOUT=90s \
  bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
# exit 0
# Native acceptance summary: 33 passed, 0 failed, 10 host suites + core, 22 QEMU scenarios
```

## Honest failure record during development

The first ATA QEMU attempt after adding masked yield failed with `exit 1` and `NORTHSTAR_KERNEL_EXCEPTION cpl=0 vector=32`: ATA PIO builds had PIT enabled but did not route vector 32 to the timer handler. Enabling the PIT gate for `northstar_ata_pio_test` exposed that configuration mismatch.

The next retry still failed with the same vector because CPL0 dispatch only accepted idle-context timer IRQs. The final routing fix admits IRQ0 only for idle or explicit ATA/FAT16 builds, and the handler returns without scheduling for a root CPL0 frame. A subsequent timer-preemption run briefly failed with `ticks=71 preemptions=0` because the first guard also short-circuited CPL3 frames; narrowing it to `current_id() == ROOT_TASK_ID` fixed that regression.

After those fixes, ATA, FAT16 user ABI, timer-preemption, host tests, and the complete native suite all passed.

## Boundaries

This slice proves that PIT ticks can advance during the actual ATA command lock/wait path in QEMU, rather than only being enabled at boot. It does not inject a permanent-BSY QEMU device fault or claim that every historical intermittent CI timeout cause is eliminated. True SMP, DMA, hardware-controller behavior, and a fully asynchronous block-I/O completion model remain outside the slice.

## Raw logs

- `/tmp/northstar-slice19-ata-qemu.log`
- `/tmp/northstar-slice19-fat16-user.log`
- `/tmp/northstar-slice19-timer.log`
- `/tmp/northstar-slice19-native-suite.log`
- `/tmp/northstar-slice19-host-final3.log`
- `/tmp/northstar-slice19-cargo-final3.log`
