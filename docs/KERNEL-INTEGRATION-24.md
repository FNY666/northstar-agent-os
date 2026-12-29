# KERNEL-INTEGRATION-24 — bounded FAT16 positional write

Branch: `native/kernel-x86_64-v0`
Base: `c33e39ed29b6a6af5d68d8fad1a13fcf8cab6e88`

## Scope

This slice adds a real positional-write operation to the native Rust x86_64 FAT16 ABI. It is syscall `33`, following the existing `open/read/write/create/seek/stat/pread` functionality. Capability ABI `22–29` and the semantics of the existing file syscalls remain unchanged.

`pwrite` takes a writable descriptor, user buffer, bounded byte count, and an explicit file offset. The descriptor's live offset is not advanced by a successful positional write. The current FAT16 writer is append-only, so the bounded positional-write ABI accepts only `offset == file.len()`; a non-EOF positional offset returns the existing `ABI_UNSUPPORTED` classification (`-38`) rather than pretending to support random overwrite or sparse files.

## Implementation

- `main.rs` defines `SYS_FS_PWRITE = 33` and dispatches it through the real `int 0x80` trap.
- `handle_fs_pwrite` validates current-task ownership, descriptor validity, writable policy, bounded write size, checked offset conversion, user-buffer accessibility, FAT16 file-size bounds, device availability, and FAT16 write errors.
- User bytes are copied into the kernel scratch buffer before ATA/FAT16 I/O. The existing `write_file_at_with_scratch` path performs the actual FAT16 update and preserves its append-only offset rule.
- `FileTable::complete_positional_write` updates the descriptor's file metadata without changing its descriptor offset. This is the key distinction from ordinary `write`.
- The CPL3 test creates `NEW.TXT`, writes the first 17 bytes with `pwrite(offset=0)`, checks that `fstat` reports size `17` and offset `0`, rejects `pwrite(offset=1)` with `-38`, rejects an inaccessible user address with `-14`, then seeks to `17` and completes the file through ordinary sequential write.
- The harness requires the pwrite marker on the initial boot and updates the final ABI marker on both initial and cold-reboot runs. Cold reboot intentionally checks the persisted-file readback path instead of requiring pwrite to execute a second time.

## QEMU evidence

Command:

```text
NORTHSTAR_QEMU_TIMEOUT=90s \
  sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

The first run exposed a real harness/invariant defect: initial boot completed the pwrite path, but cold reboot correctly took the existing-file readback path and therefore did not emit the pwrite observation. `kernel_schedule_finished()` nevertheless required `OBSERVED_FS_PWRITE` unconditionally; cold reboot emitted `NORTHSTAR_KERNEL_FAIL final_invariant_check` and QEMU exited `35` instead of the harness contract's `33`. No ATA or pwrite data-path failure was observed.

The minimal fix was to make the final invariant accept `OBSERVED_FS_PWRITE || OBSERVED_FS_COLD_BOOT_READBACK`, without fabricating a pwrite marker on cold boot. The initial boot still requires and emits the real pwrite observation; cold boot requires the real persisted readback observation.

After that fix the command exited `0` for both boots. Initial serial output included:

```text
NORTHSTAR_FS_PWRITE_OK task=2 fd=1 offset=0 bytes=17 preserved_offset=0 invalid_offset=1 bad_address=1
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
```

Cold-reboot serial output included:

```text
NORTHSTAR_FS_COLD_BOOT_READBACK_OK task=2 file=NEW.TXT exact=1
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
```

The pwrite marker is emitted only after the CPL3 assembly has checked the successful 17-byte write, preserved descriptor offset `0`, rejected the non-EOF offset, and rejected the bad user address. The exact cold-reboot readback proves the data persisted through the FAT16 image and that the ordinary append completion produced the expected file.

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

The full native suite was rerun after the pwrite implementation and cold-boot invariant fix:

```text
NORTHSTAR_NATIVE_TEST_TIMEOUT=240 NORTHSTAR_QEMU_TIMEOUT=90s \
  bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
# exit 0
# Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

## Boundaries

This proves bounded positional writes for existing writable FAT16 regular files, including a real CPL3 call, descriptor-offset preservation, non-EOF rejection, bad-address rejection, and cold-reboot persistence. It does not add random overwrite, sparse-file semantics, vectored or asynchronous I/O, shared descriptor objects, directory writes, or SMP concurrent access. The append-only FAT16 limitation is explicit and returns `-38` for unsupported non-EOF offsets.
