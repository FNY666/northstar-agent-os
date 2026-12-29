# KERNEL-INTEGRATION-25 — bounded FAT16 root directory listing from CPL3

Branch: `native/kernel-x86_64-v0`
Base: `5b5cc9dbfc1c867c9ee0c1ac573c94e1a26e84be`

## Scope

This slice closes the real CPL3 path for the existing bounded FAT16 root-directory listing operation. The kernel already had syscall `17` and a bounded `list_root_files` implementation, but the FAT16 user ABI had not exercised it from an untrusted task. This slice adds a real user-mode call and verifies the returned directory records, user-copy validation, capacity rejection, and cold-reboot behavior.

The ABI returns fixed 11-byte FAT 8.3 short names. The handler accepts a requested capacity from `1` through `32` entries and rejects a capacity that cannot hold the complete bounded root listing with the existing read-size classification (`-7`). It rejects inaccessible user output with `-14`. The filesystem implementation continues to skip deleted entries, directories, volume labels, and long-name records.

## Implementation and CPL3 verification

- `user_task_a_fat16_abi.S` calls syscall `17` through the real `int 0x80` path before opening files.
- It requests the full bounded capacity (`32` entries), checks that the initial image returns exactly two entries, and compares the returned 11-byte records with `INIT    ELF` and `PROBE   TXT`.
- It separately verifies an inaccessible output address returns `-14` and a requested capacity of `33` returns `-7`.
- After the first boot creates `NEW.TXT`, the same CPL3 code runs again after a cold reboot and verifies exactly three entries, including the persisted `NEW.TXT` record count while retaining the two known-name checks.
- The kernel emits distinct markers only after those CPL3 assertions pass:
  - `NORTHSTAR_FS_LIST_OK task=2 entries=2 init=1 probe=1 bad_address=1 oversized=1`
  - `NORTHSTAR_FS_LIST_OK task=2 entries=3 init=1 probe=1 new=1 bad_address=1 oversized=1`
- The final FAT16 ABI invariant requires the list observation on both boot paths, and the harness requires the corresponding marker for each boot.

## QEMU evidence

Command:

```text
NORTHSTAR_QEMU_TIMEOUT=90s \
  sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

The first implementation attempt failed honestly on the cold-reboot boundary. It requested only two entries. The initial image had `INIT.ELF` and `PROBE.TXT`, so the call returned two and emitted the initial marker. After the first boot created `NEW.TXT`, the cold-reboot root directory contained three regular files; the bounded listing correctly refused the two-entry capacity, the CPL3 task exited, and QEMU timed out with status `124` instead of the expected `33`. This was a test-call capacity error, not a kernel listing data corruption or a hidden success.

The fix was to request the full capacity `32`, accept exactly two entries on initial boot or three on cold reboot, and use separate markers. No production capacity was reduced and no marker was printed without CPL3 content/error assertions.

The repaired command exited `0` for both boots. Initial serial output included:

```text
NORTHSTAR_FS_LIST_OK task=2 entries=2 init=1 probe=1 bad_address=1 oversized=1
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_list_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
```

Cold-reboot serial output included:

```text
NORTHSTAR_FS_LIST_OK task=2 entries=3 init=1 probe=1 new=1 bad_address=1 oversized=1
NORTHSTAR_FS_COLD_BOOT_READBACK_OK task=2 file=NEW.TXT exact=1
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_list_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
```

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

The full native suite passed after the cold-reboot capacity fix:

```text
NORTHSTAR_NATIVE_TEST_TIMEOUT=240 NORTHSTAR_QEMU_TIMEOUT=90s \
  bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
# exit 0
# Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

## Boundaries

This slice proves bounded fixed-root FAT16 directory enumeration from CPL3, including exact returned names, user-pointer validation, capacity rejection, and persistence-sensitive cold-reboot counts. It does not add long-file-name records, subdirectories, directory mutation, pagination, or SMP concurrent enumeration. The existing maximum of 32 entries remains unchanged.
