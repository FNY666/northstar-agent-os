# KERNEL-INTEGRATION-20 — permanent-BSY ATA deadline acceptance

Branch: `native/kernel-x86_64-v0`
Base: `558aa46d0c5df07300350d04c4fc3408eed89626`

## Scope

This slice adds an independent QEMU acceptance scenario for the permanent-`BSY` case that the previous slice's deadline fix was designed to contain. The scenario boots the real BIOS/floppy kernel, attaches a real QEMU primary-master IDE raw disk, completes the normal ATA probe, then enables a test-build-only controller-status fault that makes every subsequent ATA status read appear permanently `BSY` (`0x80`). It then calls the real `ata_pio::read_sector()` path, including `InterruptSpinGuard`, `yield_to_host_masked()`, PIT IRQ0 delivery, and the monotonic deadline.

The injection is deliberately restricted to `northstar_ata_pio_test` builds and is not CPL3-reachable or present in production/default builds. It models the controller's status response at the ATA port-read boundary; it is not a claim that QEMU's standard IDE model has a user-facing switch for a physically stuck controller.

## Implementation

- `ata_pio.rs` adds a test-build-only atomic permanent-BSY status override and an explicit enable function.
- `build.rs` accepts the isolated `NORTHSTAR_ATA_PIO_TEST=permanent_busy` phase.
- `main.rs` probes the attached disk normally, enables the fault, invokes real `read_sector()`, and only emits success after receiving `AtaError::Timeout` with `last_status=0x80`.
- `tests/run-ata-permanent-busy-qemu.sh` runs the scenario with a fresh 16 MiB raw disk and validates the exit contract and markers.
- `run-native-suite.sh` includes the independent scenario without changing the ordinary ATA write/read phases.

## QEMU evidence

Command:

```text
NORTHSTAR_QEMU_TIMEOUT=90s \
  sh kernel/northstar-kernel-x86_64/tests/run-ata-permanent-busy-qemu.sh
```

Result: exit `0`.

Required evidence from the serial log:

```text
NORTHSTAR_TIMER_READY hz=100 vector=32
NORTHSTAR_ATA_DEVICE_READY bus=primary_master protocol=pio addressing=lba28 sectors=32768 sector_bytes=512
NORTHSTAR_TIMER_TICK count=1 current=1
NORTHSTAR_ATA_PERMANENT_BUSY_TIMEOUT_OK phase=command_ready last_status=0x0000000000000080 polls=1000000 pit_ticks=976 deadline_enforced=1 lock_held=1
NORTHSTAR_ATA_PIO_TEST_OK phase=permanent_busy
```

The test also rejects any kernel failure marker, any wrong ATA error classification, a nonzero exit contract, or a marker lacking nonzero polls and PIT ticks.

## Other verification

```text
sh kernel/northstar-kernel-x86_64/tests/run-ata-pio-tests.sh
# 10 passed, 0 failed; exit 0

(cd kernel/northstar-kernel-x86_64 && \
 RUSTFLAGS='-Dwarnings' cargo check --target x86_64-unknown-none)
# exit 0

sh -n kernel/northstar-kernel-x86_64/tests/run-ata-permanent-busy-qemu.sh
# exit 0

git diff --check
# exit 0
```

The full native suite was rerun with the permanent-BSY scenario included:

```text
NORTHSTAR_NATIVE_TEST_TIMEOUT=240 NORTHSTAR_QEMU_TIMEOUT=90s \
  bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
# exit 0
# Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

The first full-suite run after adding the launcher failed honestly at the source-level exit-contract test (`1 failed`): the test still expected 23 launchers while the new scenario made 24. Updating that exact maintained count to 24 fixed the suite; the permanent-BSY QEMU case passed in both runs.

## Boundaries

This proves bounded handling of a modeled permanent-BSY controller response through the real QEMU boot and kernel ATA path. It does not prove that every physical ATA controller, DMA engine, SMP interleaving, or historical intermittent FAT16 timeout cause behaves identically. The injection is intentionally test-build-only; no production fault/reset interface or new syscall was added.
