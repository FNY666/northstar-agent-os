# KERNEL-INTEGRATION-21 — bounded FAT16 file-descriptor seek

Branch: `native/kernel-x86_64-v0`
Base: `ec72e27810e3148836a80681a47c07631a3eb1e8`

## Scope

This slice adds a real FAT16 file-descriptor seek operation to the native Rust x86_64 kernel. It is syscall `30`, while the existing capability ABI syscalls `22–29` remain unchanged. The operation is exercised by a real CPL3 task through the existing `int 0x80` path; it is not a diagnostic-only marker or a host-side simulation.

The user task first reads the seven-byte prefix of `PROBE.TXT`, attempts to seek to offset `41`, and requires the kernel to return `-5` (`ABI_IO_ERROR`) because the file length is 40 bytes. It then seeks to offset `0`, requires success, reads all 40 bytes again, and reports the success marker. This proves both bounded rejection and usable repositioning of the descriptor offset.

## Implementation

- `main.rs` defines `SYS_FS_SEEK = 30`, dispatches it from the syscall trap, and implements `handle_fs_seek` with task ownership and `u64`-to-`usize` validation.
- The handler reuses `FileTable::set_offset()`. The file-table primitive accepts only `offset <= file.len()` and leaves the existing offset unchanged on failure.
- Existing `file_table_error_code()` classification is reused, so an out-of-range seek returns the established `ABI_IO_ERROR` (`-5`) without changing descriptor state.
- The final FAT16 ABI invariant now requires the seek observation, and the final ABI marker names the sequence `open_read_seek_create_write_close`.
- `user_task_a_fat16_abi.S` performs the real CPL3 calls: seek `41` -> `-5`, seek `0` -> `0`, read `40` -> `40`.
- `run-fat16-user-abi-qemu.sh` checks the new seek marker and updated final marker on both the initial boot and the cold reboot.

No capability ABI `22–29` was modified, and no production reset, drain, or test-only seek bypass was added.

## QEMU evidence

Command:

```text
NORTHSTAR_QEMU_TIMEOUT=90s \
  sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

Result: exit `0`. The scenario performed a real BIOS boot, ATA PIO FAT16 load, CPL3 execution, seek rejection, valid seek, reread, and a second cold boot using the same disk image.

Required serial evidence included:

```text
NORTHSTAR_FAT16_FILE_LOADED name=INIT.ELF bytes=2920 crc32=0x000000007c1207f9 readonly=1 source=primary_master
NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_EXEC source=fat16_root entry=0x0000000040000000 segments=2 pages=2 bytes=2920
NORTHSTAR_CPL3_ENTER task=2 cpl=3
NORTHSTAR_FS_SEEK_OK task=2 fd=0 offset=0 reread=40 bounded=1
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
```

The assembly path also verified the negative operation directly: syscall `30` with offset `41` returned `-5`; it then verified offset `0` returned `0` and syscall `11` returned exactly `40` bytes. The cold-reboot serial output repeated the seek and final ABI evidence and included:

```text
NORTHSTAR_FS_COLD_BOOT_READBACK_OK task=2 file=NEW.TXT exact=1
NORTHSTAR_FS_DESCRIPTOR_ISOLATION_OK task=3 fd=0 result=EBADF other_task_open=1
```

The first post-implementation harness run exited `1`, but this was not a kernel failure: its serial log already contained `NORTHSTAR_FS_SEEK_OK` and the new final marker, while the harness still required the obsolete `syscalls=open_read_create_write_close` string. The harness was updated to require `open_read_seek_create_write_close` (and the seek marker), then the complete FAT16 scenario passed with exit `0`.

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

NORTHSTAR_QEMU_TIMEOUT=90s sh kernel/northstar-kernel-x86_64/tests/run-ata-pio-qemu.sh
# exit 0; write, cold-restart persistence, no-device and device-error phases passed

NORTHSTAR_QEMU_TIMEOUT=90s sh kernel/northstar-kernel-x86_64/tests/run-timer-preemption-qemu.sh
# exit 0; timer preemption scenario passed
```

The complete native acceptance was rerun after the harness fix:

```text
NORTHSTAR_NATIVE_TEST_TIMEOUT=240 NORTHSTAR_QEMU_TIMEOUT=90s \
  bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
# exit 0
# Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

The full suite retained the permanent-BSY evidence from the previous slice, including `polls=1000000`, `pit_ticks=976`, `last_status=0x80`, and `deadline_enforced=1`.

## Boundaries

This proves bounded descriptor seeking for the implemented FAT16 ABI and its real CPL3 path, including rejection beyond EOF and preservation of the old offset on that rejection. It does not add or claim support for sparse files, append-specific seek policy, directories, concurrent shared descriptors, SMP interleavings, or a wall-clock file lease. Capability ABI `22–29` and unrelated FAT16 semantics remain unchanged.
