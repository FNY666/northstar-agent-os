# KERNEL-INTEGRATION-26 — reopen an existing FAT16 file as writable

Branch: `native/kernel-x86_64-v0`
Base: `ba9478380b0c591388a096da8df4d0aa773a8084`

## Scope

This slice adds a real bounded FAT16 ABI operation for reopening an existing regular file with a writable descriptor. Previously, syscall `10` opened existing files read-only and syscall `19` created writable files; after creation and reboot there was no user-visible path to obtain a writable descriptor for the persisted file.

The new syscall is `34`. It reuses the existing validated FAT16 open path and the fixed-capacity per-task descriptor table, but records `writable=1`. The descriptor remains write-only under the existing ABI policy: `fstat` proves the writable bit, while content readback is performed after closing it and reopening the same file through the normal read-only syscall `10`.

## Implementation and CPL3 verification

- `main.rs` defines `SYS_FS_OPEN_WRITABLE = 34` and dispatches it through the real `int 0x80` trap.
- `handle_fs_open` now takes an explicit writable mode; syscall `10` passes `false`, while syscall `34` passes `true`.
- The new path preserves all existing task ownership, descriptor-capacity, user-path, UTF-8, device, mount, and FAT16 error handling.
- The CPL3 test rejects an inaccessible path pointer with `-14` and a malformed path with `-22` through syscall `34`.
- After creating `NEW.TXT`, the test closes the creator descriptor, reopens the persisted file with syscall `34`, verifies `fstat.writable == 1`, emits the marker, closes the write-only descriptor, then reopens read-only and verifies the exact file contents.
- The same sequence runs after cold reboot, proving the writable reopen resolves an existing on-disk file rather than only an in-memory creation record.

## QEMU evidence

Command:

```text
NORTHSTAR_QEMU_TIMEOUT=90s \
  sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

Two real issues were found and corrected during development:

1. The first QEMU attempt opened the writable descriptor successfully and emitted its marker, but then tried to read through that descriptor. Existing ABI semantics intentionally make writable descriptors write-only, so the CPL3 task exited and QEMU timed out with status `124`. The test was corrected to close the writable descriptor and use a normal read-only reopen for content verification; the kernel semantics were not weakened.
2. The next run passed the writable path but the harness still required the old final syscall-sequence marker. The kernel emitted the old sequence, so the harness failed on missing evidence. The final marker contract was updated to include `open_writable`, then the scenario was rerun.

The repaired scenario exited `0` for both initial boot and cold reboot. Initial serial output included:

```text
NORTHSTAR_FS_OPEN_WRITABLE_OK task=2 fd=1 writable=1 persisted=1 bad_address=1 invalid_path=1
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_list_open_writable_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
```

Cold-reboot serial output included:

```text
NORTHSTAR_FS_OPEN_WRITABLE_OK task=2 fd=1 writable=1 persisted=1 bad_address=1 invalid_path=1
NORTHSTAR_FS_COLD_BOOT_READBACK_OK task=2 file=NEW.TXT exact=1
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_list_open_writable_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
```

The marker is emitted only after CPL3 has checked both negative path cases, reopened descriptor `1`, and confirmed through `fstat` that the existing file is writable. The exact readback is deliberately performed through a separate read-only descriptor, preserving the existing write-only descriptor policy.

## Other verification

```text
git diff --check
# exit 0

sh -n kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
# exit 0

(cd kernel/northstar-kernel-x86_64 && \
 RUSTFLAGS='-Dwarnings' cargo check --target x86_64-unknown-none)
# exit 0

sh kernel/northstar-kernel-x86_64/tests/run-ata-pio-tests.sh
# 10 passed, 0 failed; exit 0
```

The full native suite passed after the writable-reopen and marker-contract fixes:

```text
NORTHSTAR_NATIVE_TEST_TIMEOUT=240 NORTHSTAR_QEMU_TIMEOUT=90s \
  bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
# exit 0
# Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

## Boundaries

This slice proves bounded existing-file writable reopen, writable metadata reporting, invalid-user-path rejection, persistence across cold reboot, and compatibility with the existing write-only descriptor policy. It does not add read-write shared descriptors, append flags, truncate, rename, delete, long-file-name support, directory mutation, or SMP concurrent access.
