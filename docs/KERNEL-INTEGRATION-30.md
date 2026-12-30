# KERNEL-INTEGRATION-30 — FAT16 truncate 扩展、零填充与事务回滚

Branch: `native/kernel-x86_64-v0`
Base: `ead53ea65f7feec13b608a73af4d2d4b7724fd28`

## Scope

本片把 FAT16 syscall 35 从“只支持缩短”扩展为支持 `new_size > current_size`。真实用户态流程把 `NEW.TXT` 从 17 字节扩展到 557 字节，跨越两个 512 字节 cluster，验证扩展区 540 字节全部为零；随后缩回 17 字节，验证新增尾部 cluster 释放、EOC 正确和后续文件复用。第二次 QEMU 使用同一磁盘冷启动，验证目录长度、FAT 链和复用结果持久化。

本片没有修改 `main` 分支，没有整分支合并，没有新增 syscall ABI 或测试后门。

## Implementation

- `Volume::truncate_file_io` 在扩展请求上转入独立的 `#[inline(never)] extend_file_io`，把 FAT chain 校验、cluster 需求计算和额外 cluster 分配保持在受控栈帧内。
- `extend_file_io` 先校验现有 `File` 记录、现有链和旧 tail，再分配所需的额外 cluster；若原文件为空，也正确设置新起始 cluster。
- 独立的 `#[inline(never)] write_zero_file_data` 从旧文件尾部开始处理非对齐 sector、完整 zero sector 和最后不足一个 sector 的尾部，并在写入后 flush。
- 零填充成功后通过既有 `commit_fat_append_io` 提交新链；FAT 提交失败由既有 append rollback 释放新分配链。
- 目录项更新失败时先恢复目录项，再回滚 FAT append；目录记录校验失败或目录几何非法时同样回滚。只有目录更新成功后才更新内存 `File` 的起始 cluster 和长度。
- syscall 35 保持既有成功返回值语义：返回新的文件长度，而不是零。
- 用户态读回遵守现有 ABI 权限：扩展后关闭 writable descriptor、只读重开做 stat/零读回；缩回前重新打开 writable descriptor。这样验收同时覆盖 descriptor 权限边界而不放宽生产读取规则。

## Dedicated QEMU evidence

命令：

```text
NORTHSTAR_QEMU_TIMEOUT=30s \
  sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

专用 harness 退出码为 `0`；首次启动和冷启动均通过预期 `isa-debug-exit=33`。最终源码中没有 `DEBUG_TRUNCATE` 临时 marker。

首次启动关键串口 marker：

```text
NORTHSTAR_FS_TRUNCATE_OK task=2 fd=1 old_size=45 new_size=17 released_tail_clusters=0 offset_clamped=1 persisted=1
NORTHSTAR_FS_TRUNCATE_EXTEND_OK task=2 old_size=17 new_size=557 allocated_clusters=1 zero_fill_bytes=540 readback_zero=1 persisted=1
NORTHSTAR_FS_TRUNCATE_CROSS_CLUSTER_OK task=2 old_size=557 new_size=17 released_tail_clusters=1 fat_eoc=1 reused_cluster=1 persisted=1
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_list_open_writable_append_truncate_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
```

冷启动关键串口 marker：

```text
NORTHSTAR_FS_LIST_OK task=2 entries=4 init=1 probe=1 new=1 reuse=1 bad_address=1 oversized=1
NORTHSTAR_FS_OPEN_WRITABLE_COLD_OK task=2 fd=1 writable=1 append_persisted=1
NORTHSTAR_FS_TRUNCATE_COLD_OK task=2 file=NEW.TXT size=17 exact=1 released_tail_clusters_persisted=1 reuse_persisted=1
NORTHSTAR_FS_COLD_BOOT_READBACK_OK task=2 file=NEW.TXT exact=1
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_list_open_writable_append_truncate_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
```

这些 marker 共同证明：扩展跨越 cluster 边界、扩展区 540 字节读回全零、目录长度和 FAT 链持久化、缩回释放一个尾部 cluster、释放 cluster 被后续文件复用，且冷启动后仍成立。

## Verification

```text
sh -n kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
# exit 0

git diff --check
# exit 0

RUSTFLAGS='-Dwarnings' cargo check \
  --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml \
  --target x86_64-unknown-none
# exit 0

NORTHSTAR_QEMU_TIMEOUT=30s \
  sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
# exit 0; first boot + cold boot passed

NORTHSTAR_QEMU_TIMEOUT=90s \
  bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
# exit 0
# Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

## Boundaries

本片覆盖真实 FAT16 扩展、跨 cluster 零填充、目录更新、FAT append rollback 边界、缩回尾部释放、后续 cluster 复用和冷启动持久化。仍未覆盖真 SMP/跨 CPU 并发 truncate 与 write、断电发生在 zero-fill 或 FAT/目录提交之间、分区卷、LFN、rename/delete、ATA 介质损坏恢复以及增长型 truncate 的大于 `MAX_FILE_BYTES` 错误矩阵。
