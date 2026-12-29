# KERNEL-INTEGRATION-22 — bounded FAT16 file-descriptor stat

Branch: `native/kernel-x86_64-v0`
Base: `b4b0173cca1d5944eb9a15c74398a7dc1009ae57`

## Scope

This slice adds a real FAT16 file-descriptor metadata query to the native Rust x86_64 kernel. It is syscall `31`, and it does not modify the existing capability ABI `22–29` or the previous seek syscall `30`.

The syscall writes a fixed 24-byte little-endian record to a CPL3 buffer:

```text
bytes  0.. 8: file size
bytes  8..16: current descriptor offset
bytes 16..24: writable flag (0 or 1)
```

The operation is exercised through the real `int 0x80` path. It is not a serial-only diagnostic. The user task opens `PROBE.TXT`, queries metadata, verifies size `40`, offset `0`, and read-only state, then verifies invalid descriptor and invalid user address rejection before continuing with the existing read/seek/write/close flow.

## Implementation

- `main.rs` defines `SYS_FS_STAT = 31` and dispatches it from the syscall trap.
- `handle_fs_stat` validates the current task ownership, resolves the descriptor through the existing `FileTable`, encodes bounded metadata, and uses `copy_to_user` for page/access validation before writing.
- Existing error taxonomy is reused: invalid descriptor returns `ABI_BAD_DESCRIPTOR` (`-9`), and an inaccessible output buffer returns `ABI_BAD_ADDRESS` (`-14`). No descriptor or file state is changed by the query.
- `user_task_a_fat16_abi.S` performs the valid query and both negative cases from CPL3, then reports `NORTHSTAR_FS_STAT_OK` only after checking all returned fields and error codes.
- `run-fat16-user-abi-qemu.sh` validates the stat marker and the updated final syscall sequence on both initial boot and cold reboot.

## QEMU evidence

Command:

```text
NORTHSTAR_QEMU_TIMEOUT=90s \
  sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

Result: exit `0`. The scenario used a real BIOS boot, ATA PIO FAT16 disk, CPL3 syscall trap, and a second cold boot with the same disk image.

Required serial evidence included:

```text
NORTHSTAR_FAT16_FILE_LOADED name=INIT.ELF bytes=2920 crc32=0x00000000aeb13e88 readonly=1 source=primary_master
NORTHSTAR_CPL3_ENTER task=2 cpl=3
NORTHSTAR_FS_STAT_OK task=2 fd=0 size=40 offset=0 writable=0 invalid_fd=1 bad_address=1
NORTHSTAR_FS_SEEK_OK task=2 fd=0 offset=0 reread=40 bounded=1
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
```

The same final marker appeared after cold reboot, alongside the existing exact persistence and descriptor-isolation markers:

```text
NORTHSTAR_FS_COLD_BOOT_READBACK_OK task=2 file=NEW.TXT exact=1
NORTHSTAR_FS_DESCRIPTOR_ISOLATION_OK task=3 fd=0 result=EBADF other_task_open=1
```

The `NORTHSTAR_FS_STAT_OK` marker is emitted only after the CPL3 assembly has checked `size=40`, `offset=0`, `writable=0`, invalid fd `-9`, and bad output address `-14`.

## Other verification

```text
sh kernel/northstar-kernel-x86_64/tests/run-ata-pio-tests.sh
# 10 passed, 0 failed; exit 0

(cd kernel/northstar-kernel-x86_64 && \
 RUSTFLAGS='-Dwarnings' cargo check --target x86_64-unknown-none)
# exit 0

sh -n kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
# exit 0

git diff --check
# exit 0
```

The complete native acceptance was rerun after the QEMU harness update:

```text
NORTHSTAR_NATIVE_TEST_TIMEOUT=240 NORTHSTAR_QEMU_TIMEOUT=90s \
  bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
# exit 0
# Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

One initial static-check invocation used the kernel subdirectory while passing a repository-root-relative script path and exited `2` with `sh: cannot open ...: No such file`. This was an execution-directory error, not a code or test failure. The command was immediately rerun from the repository root with the cargo check scoped to the kernel directory and passed.

## Boundaries

This implements bounded metadata reporting for the existing regular-file descriptors. It does not add directory stat, timestamps, ownership, permissions beyond the existing writable bit, symlink handling, shared descriptors, or a new persistence format. It also does not alter capability ABI `22–29` or the established FAT16 seek semantics.
