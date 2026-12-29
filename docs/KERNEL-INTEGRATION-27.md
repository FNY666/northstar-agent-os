# KERNEL-INTEGRATION-27 — writable reopen append persistence

Branch: `native/kernel-x86_64-v0`
Base: `2ccf8516c6af8fe9e9816a3f91273d893e758b8a`

## Scope

This slice closes the executable behavior of the syscall `34` writable reopen path. Slice 26 proved that an existing FAT16 file can be reopened with `writable=1`; this slice proves that the reopened descriptor is usable for the existing append-only write contract, and that the resulting directory size, FAT chain, and data survive a power-on-style QEMU restart.

No new syscall was added. The existing CPL3 path uses syscall `30` to seek the reopened descriptor to the current file length and syscall `18` to append one byte. The descriptor remains write-only: the test closes it before reopening the file read-only for content verification.

## Implementation and CPL3 verification

- The CPL3 FAT16 ABI test now seeks reopened `NEW.TXT` to its exact 40-byte size and writes the one-byte suffix `!` through fd 1.
- The append marker is emitted only after syscall `30` returns offset `40` and syscall `18` returns one written byte.
- The test reopens the file read-only and verifies all 41 bytes: the original 40-byte payload followed by `!`.
- A cold reboot reopens the same on-disk file with syscall `34`, proves `writable=1`, and then verifies the same 41-byte payload through syscall `10`.
- The production append-only boundary is preserved: no overwrite, sparse write, truncate, rename, delete, or new ABI was introduced.
- The kernel’s final ABI marker and the harness required-marker contract were updated to name the exercised append capability explicitly.

## QEMU evidence

Command:

```text
NORTHSTAR_QEMU_TIMEOUT=90s \
  sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

The first attempt exposed a real harness contract failure, not a kernel failure: the new CPL3 marker and append path passed, but the final kernel marker still advertised the old syscall sequence and the harness rejected the missing `open_writable_append` evidence. The final marker was corrected and the complete scenario was rerun. No QEMU timeout or data-path failure occurred in the repaired run.

Initial-boot serial evidence:

```text
NORTHSTAR_FS_OPEN_WRITABLE_OK task=2 fd=1 writable=1 persisted=1 bad_address=1 invalid_path=1
NORTHSTAR_FS_OPEN_WRITABLE_APPEND_OK task=2 fd=1 seek=40 bytes=1 persisted=1
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_list_open_writable_append_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
```

Cold-reboot serial evidence:

```text
NORTHSTAR_FS_OPEN_WRITABLE_OK task=2 fd=1 writable=1 persisted=1 bad_address=1 invalid_path=1
NORTHSTAR_FS_OPEN_WRITABLE_COLD_OK task=2 fd=1 writable=1 append_persisted=1
NORTHSTAR_FS_COLD_BOOT_READBACK_OK task=2 file=NEW.TXT exact=1
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_list_open_writable_append_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
```

The dedicated harness exited `0` for both initial boot and cold reboot. Both were real CPL3 `int 0x80` executions against the FAT16 image; the append was not simulated by directly editing the disk image or emitting a marker before the write/read assertions.

## Other verification

```text
git diff --check
# exit 0

sh -n kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
# exit 0

(cd kernel/northstar-kernel-x86_64 && \
 RUSTFLAGS='-Dwarnings' cargo check --target x86_64-unknown-none)
# Finished successfully; exit 0

sh kernel/northstar-kernel-x86_64/tests/run-ata-pio-tests.sh
# 10 passed, 0 failed; exit 0

NORTHSTAR_NATIVE_TEST_TIMEOUT=240 NORTHSTAR_QEMU_TIMEOUT=90s \
  bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
# exit 0
# Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

## Boundaries

This slice proves existing-file writable reopen followed by a real append, exact readback, and cold-reboot persistence. It does not add random overwrite, truncate, rename, delete, long-file-name support, directory mutation, read-write shared descriptors, or SMP concurrent access. The previously observed intermittent FAT16 timeout root cause is not claimed fixed by this slice; this run completed without a timeout.
