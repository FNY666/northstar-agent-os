# KERNEL-INTEGRATION-23 — bounded FAT16 positional read

Branch: `native/kernel-x86_64-v0`
Base: `a7d89882db4f770b86eaf1ab51d7db6fa5c76ec0`

## Scope

This slice adds a real positional-read operation to the native Rust x86_64 FAT16 ABI. It is syscall `32`, following the existing `open/read/stat/seek` functionality, and it does not modify capability ABI `22–29` or the semantics of syscalls `30` and `31`.

`pread` takes a descriptor, user buffer, bounded byte count, and an explicit file offset. It reads from that position but does not advance the descriptor's live offset. The implementation uses the existing checked FAT16 `read_file_at` path and the existing user-page validation/copy path.

## Implementation

- `main.rs` defines `SYS_FS_PREAD = 32` and dispatches it through the real `int 0x80` trap.
- `handle_fs_pread` validates current-task ownership, descriptor validity, read-only policy, bounded count, checked offset conversion, user-buffer writability, device availability, and FAT16 read errors.
- The handler deliberately does not call `FileTable::set_offset`; therefore a successful positional read cannot mutate the descriptor offset.
- Existing error classification is preserved: invalid descriptor returns `-9`, inaccessible user output returns `-14`, oversized reads use the existing read-size classification, and invalid offset conversion returns the existing invalid-argument error.
- The CPL3 test reads the first seven bytes with `pread(offset=0)`, confirms the descriptor offset remains `7` after an earlier sequential read, and verifies invalid descriptor and bad-address rejection.
- The FAT16 harness checks the new marker on the initial boot and cold reboot and updates the final syscall sequence.

## QEMU evidence

Command:

```text
NORTHSTAR_QEMU_TIMEOUT=90s \
  sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

Result: exit `0` for both the initial boot and the cold reboot. The serial output included:

```text
NORTHSTAR_CPL3_ENTER task=2 cpl=3
NORTHSTAR_FS_STAT_OK task=2 fd=0 size=40 offset=0 writable=0 invalid_fd=1 bad_address=1
NORTHSTAR_FS_PREAD_OK task=2 fd=0 offset=0 bytes=7 preserved_offset=7 invalid_fd=1 bad_address=1
NORTHSTAR_FS_SEEK_OK task=2 fd=0 offset=0 reread=40 bounded=1
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
```

The marker is emitted only after the CPL3 assembly has checked that `pread` returned exactly seven bytes matching the file prefix, that a subsequent `fstat` reports the live offset as `7`, that invalid descriptor returns `-9`, and that a bad user address returns `-14`. The later ordinary read still consumes the remaining 33 bytes and the seek test still rereads all 40 bytes, proving the existing sequential path remains intact.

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

The full native suite was rerun after the pread implementation and harness update:

```text
NORTHSTAR_NATIVE_TEST_TIMEOUT=240 NORTHSTAR_QEMU_TIMEOUT=90s \
  bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
# exit 0
# Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

## Boundaries

This proves bounded positional reads for existing regular-file descriptors and explicitly proves offset preservation. It does not add vectored I/O, asynchronous I/O, shared descriptor objects, directory reads, write-position operations, sparse-file semantics, or SMP concurrent access. Capability ABI `22–29` remains unchanged.
