# KERNEL-INTEGRATION-17 — PIT deadline for ATA waits

Branch: `native/kernel-x86_64-v0`
Base: `566b55dc9ca42606808ab2db6290d7739b19380d`

## Scope and intent

This slice adds a real monotonic deadline to native ATA PIO status waits. It uses the existing 100 Hz PIT tick source (`OBSERVED_TIMER_TICKS`) rather than introducing TSC/HPET or a new clock ABI. `ATA_TIMEOUT_TICKS = 3_000`, approximately 30 seconds at the configured PIT rate. The existing `MAX_STATUS_POLLS = 1_000_000` remains as a fallback if the tick source does not advance.

The FAT16 boot path now enables PIT IRQ0 so ATA waits have a monotonic source. To preserve the deterministic cooperative scheduling contract of ordinary FAT16 scenarios, FAT16 PIT interrupts only advance the tick counter unless the dedicated timer-preemption or idle-task mode is active. Timer-preemption and idle-task QEMU tests retain their existing scheduling behavior.

The timeout retains the existing `AtaError::Timeout` classification and records `phase`, `last_status`, `last_error`, and `polls`. No syscall or filesystem ABI was changed.

This slice does **not** prove that the intermittent FAT16 timeout root cause seen in historical CI has been fixed. It adds a bounded time guarantee and a real clock source, but the historical CI failure mechanism has not been reproduced and eliminated.

## Implementation

- `kernel/northstar-kernel-x86_64/src/main.rs`
  - exposes the existing PIT tick counter through `monotonic_timer_ticks()`;
  - enables PIT for FAT16 boots;
  - prevents non-dedicated FAT16 modes from timer-preempting tasks while still counting ticks for ATA deadlines.
- `kernel/northstar-kernel-x86_64/src/ata_pio.rs`
  - starts a tick deadline for each non-test x86_64 ATA status wait;
  - returns the existing timeout variant after 3,000 elapsed PIT ticks;
  - preserves the poll-budget fallback and diagnostic fields.

## Verification

All commands below were run against the slice worktree. The scripts that declare `#!/usr/bin/env bash` were invoked with `bash`; the individual QEMU scripts were invoked with `sh` as declared.

### Focused host and static checks

```text
sh kernel/northstar-kernel-x86_64/tests/run-ata-pio-tests.sh
# 10 passed; 0 failed; exit 0

(cd kernel/northstar-kernel-x86_64 && RUSTFLAGS='-Dwarnings' cargo check --target x86_64-unknown-none)
# exit 0

git diff --check
# exit 0
```

### Real QEMU focused checks

```text
NORTHSTAR_QEMU_TIMEOUT=90s sh kernel/northstar-kernel-x86_64/tests/run-ata-pio-qemu.sh
# exit 0

NORTHSTAR_QEMU_TIMEOUT=90s sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
# exit 0

NORTHSTAR_QEMU_TIMEOUT=90s sh kernel/northstar-kernel-x86_64/tests/run-timer-preemption-qemu.sh
# exit 0

NORTHSTAR_QEMU_TIMEOUT=90s sh kernel/northstar-kernel-x86_64/tests/run-fat16-qemu.sh
# exit 0; all 6 FAT16 scenarios passed
```

Observed markers include:

```text
NORTHSTAR_ATA_WRITE_READ_OK lba=42 sectors=32768 pio_words=256 flush_cache=1 verified=1
NORTHSTAR_ATA_PERSISTENCE_OK phase=cold_restart lba=42 read_only=1 data_match=1
NORTHSTAR_ATA_NO_DEVICE_OK probe=bounded_absent_status
NORTHSTAR_ATA_DEVICE_ERROR_OK reason=invalid_command status=0x0000000000000041 error=0x0000000000000004 command_rejected=1
NORTHSTAR_FS_USER_WRITE_OK task=2 create=exclusive append=1 readonly_denied=1 user_copy_before_io=1
NORTHSTAR_FS_COLD_BOOT_READBACK_OK task=2 file=NEW.TXT exact=1
NORTHSTAR_TIMER_SCHEDULER_EVIDENCE ticks=70 timer_preemptions=54 core_preemptions=54
NORTHSTAR_TIMER_PREEMPTION_OK
```

The ordinary FAT16 regression initially exposed a real scheduling regression after enabling PIT: `NORTHSTAR_KERNEL_FAIL final_invariant_check`, QEMU status 35 instead of 33, with an unintended `NORTHSTAR_TIMER_PREEMPT from=3 to=2`. The non-preemptive FAT16 tick-only guard described above was added, and the complete `run-fat16-qemu.sh` matrix then passed with no `NORTHSTAR_KERNEL_FAIL`.

### Full native acceptance

```text
NORTHSTAR_NATIVE_TEST_TIMEOUT=180 NORTHSTAR_QEMU_TIMEOUT=90s \
  bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
# exit 0
# Native acceptance summary: 33 passed, 0 failed, 10 host suites + core, 22 QEMU scenarios
```

The first full-suite attempt before the guard was a real failure: `32 passed, 1 failed`, only `qemu/run-fat16-qemu` failed. After the fix, all 33 suites passed, including the ATA, FAT16, timer, process, fault, capability, audit, memory, and BIOS scenarios.

## Boundaries and honest status

- The 3,000-tick deadline is now a real monotonic PIT-based bound in native x86_64 ATA waits.
- The poll budget remains a fallback, not the primary time guarantee when PIT is active.
- Focused QEMU and the full local native suite pass, including FAT16 cold-reboot readback and timer preemption.
- The historical intermittent CI FAT16 timeout was not reproduced in this slice; therefore this document does not claim its root cause is fixed.
- TSC/HPET, asynchronous block I/O, true SMP/CPU concurrency, and hardware-controller behavior remain outside this slice.

## Raw logs

- `/tmp/northstar-slice17-ata-pio-final.log`
- `/tmp/northstar-slice17-fat16-user-final.log`
- `/tmp/northstar-slice17-timer-final.log`
- `/tmp/northstar-slice17-fat16-regression.log`
- `/tmp/northstar-slice17-native-suite-final.log`
- `/tmp/northstar-slice17-cargo-x86-final.log`
