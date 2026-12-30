# KERNEL-INTEGRATION-28 — FAT16 truncate syscall 35

Branch: `native/kernel-x86_64-v0`
Base: `7d885c6dbfd43005d8df7bbb3df58ee86cc9a821`

## Scope

本片实现 FAT16 既有文件的缩短型 truncate syscall `35`。只允许把文件缩短到当前长度以内；扩展、只读 descriptor、无效 descriptor 和非法参数继续走既有错误 ABI。truncate 成功后，目录文件长度、FAT 链和 descriptor 元数据一起更新，descriptor offset 被钳制到新文件长度。

本片没有修改 syscall `22–29`，没有增加第二套账本或测试后门，也没有修改 `main` 分支。

## Implementation

- `CachedVolume::truncate_file` / `truncate_file_with_scratch` 和 `Volume::truncate_file_io` 实现 FAT16 链验证、保留链截断、尾部 cluster 释放、目录项长度更新以及失败时的 FAT/目录回滚。
- `FileTable::complete_truncate` 只接受 writable descriptor，并将 offset 更新为 `min(old_offset, new_length)`。
- `main.rs` 增加 `SYS_FS_TRUNCATE = 35`、CPL3 handler 和真实 `int 0x80` dispatch。
- FAT16 user ABI 的 task A kernel stack 从 1 页扩为现有的 4 页 `PROCESS_KERNEL_STACK_PAGES` 配置。这个修复是本片关键根因修复：原先 truncate 的 FAT/目录嵌套调用在一页栈配置下破坏后续 trap/IPC 控制流。
- CPL3 场景通过 fd 1 追加 `!` 后将 `NEW.TXT` 从 45 字节缩短到 17 字节，关闭后重新只读打开并精确验证 `Northstar ATA wri`；第二次冷启动再次验证磁盘持久化。

## Timeout root-cause evidence

修复前使用原始 `NORTHSTAR_QEMU_TIMEOUT=90s` 仍然返回 `124`，不是 timeout 太短。串口已经输出 truncate 成功 marker，随后在后续 descriptor/IPC 控制流中 fault cleanup，最后停在 idle：

```text
NORTHSTAR_FS_TRUNCATE_OK task=2 fd=1 old_size=45 new_size=17 released_tail_clusters=0 offset_clamped=1 persisted=1
NORTHSTAR_FS_FD_CLEANUP task=2 descriptors=4 reason=fault cleared=1
NORTHSTAR_FS_FAULT_CLEANUP_OK task=2 descriptors=4 remaining=0
NORTHSTAR_USER_PAGE_FAULT task=2 addr=0xfffffffffffffff7 error=0x0000000000000004
NORTHSTAR_IDLE_ENTER all_user_tasks_blocked=0 context=cpl0 hlt=1
QEMU exited with status 124 (expected 33 from isa-debug-exit)
```

临时控制流定位证明前三次 capacity open 已成功，问题发生在 truncate 返回后的后续控制流，而不是 ATA truncate 本身。将 FAT16 user ABI task A 的 kernel stack 从 1 页改为 4 页后，后续 IPC、task 3 descriptor isolation、fault containment 和 task 3 exit 全部正常完成；两次 QEMU 都取得 expected exit `33`，不再出现 `124`。

## Dedicated QEMU evidence

命令：

```text
NORTHSTAR_QEMU_TIMEOUT=90s \
  sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

初次启动真实串口 marker：

```text
NORTHSTAR_FS_OPEN_WRITABLE_APPEND_OK task=2 fd=1 seek=44 bytes=1 persisted=1
NORTHSTAR_FS_TRUNCATE_OK task=2 fd=1 old_size=45 new_size=17 released_tail_clusters=0 offset_clamped=1 persisted=1
NORTHSTAR_FS_USER_READ_OK task=2 file=PROBE.TXT bytes=40 eof=1 descriptor_close=1 bounds=1 errors=1
NORTHSTAR_FS_DESCRIPTOR_ISOLATION_OK task=3 fd=0 result=EBADF other_task_open=1
NORTHSTAR_FS_FD_CLEANUP task=2 descriptors=4 reason=fault cleared=1
NORTHSTAR_FS_FAULT_CLEANUP_OK task=2 descriptors=4 remaining=0
NORTHSTAR_FS_EXIT_CLEANUP_OK task=3 descriptors=1 remaining=0
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_list_open_writable_append_truncate_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
```

冷启动真实串口 marker：

```text
NORTHSTAR_FS_OPEN_WRITABLE_COLD_OK task=2 fd=1 writable=1 append_persisted=1
NORTHSTAR_FS_TRUNCATE_COLD_OK task=2 file=NEW.TXT size=17 exact=1 released_tail_clusters_persisted=0
NORTHSTAR_FS_COLD_BOOT_READBACK_OK task=2 file=NEW.TXT exact=1
NORTHSTAR_FS_DESCRIPTOR_ISOLATION_OK task=3 fd=0 result=EBADF other_task_open=1
NORTHSTAR_FS_FAULT_CLEANUP_OK task=2 descriptors=4 remaining=0
NORTHSTAR_FS_EXIT_CLEANUP_OK task=3 descriptors=1 remaining=0
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_list_open_writable_append_truncate_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
```

专用 harness 最终退出 `0`；初次启动和冷启动均为真实 CPL3 `int 0x80` 路径，均取得 expected debug-exit `33`。本场景只有一个 512-byte cluster，因此真实 QEMU marker 中 `released_tail_clusters=0`；跨 cluster 释放逻辑由生产原语实现，但本片未把不稳定的跨 cluster QEMU 场景作为通过证据。

## Verification

```text
sh -n kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
# exit 0

git diff --check
# exit 0

(cd kernel/northstar-kernel-x86_64 && \
 RUSTFLAGS='-Dwarnings' cargo check --target x86_64-unknown-none)
# Finished successfully; exit 0

NORTHSTAR_QEMU_TIMEOUT=90s \
  sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
# exit 0; initial boot and cold reboot both passed

NORTHSTAR_QEMU_TIMEOUT=90s \
  bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
# exit 0
# Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

首次误用 `sh kernel/northstar-kernel-x86_64/tests/run-native-suite.sh` 返回 shell syntax error（脚本使用 Bash 数组），没有被计入测试失败；按脚本要求改用 `bash` 后完整套件通过。完整 native suite 包含 ATA host/core 回归和全部 23 个 QEMU 场景。

## Boundaries

本片真实 QEMU 证明的是同一 cluster 内缩短、offset clamp、目录/FAT 持久化和后续 descriptor cleanup。生产 truncate 原语包含多-cluster 尾部释放与回滚逻辑，但由于当前稳定 CPL3 镜像只使用一个 cluster，本片没有宣称 QEMU 已证明跨 cluster 尾部释放。没有覆盖真 SMP、并发 truncate/write、分区卷、LFN、rename/delete 或增长型 truncate。
