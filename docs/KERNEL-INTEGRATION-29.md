# KERNEL-INTEGRATION-29 — FAT16 truncate 跨 cluster 尾部释放与复用

Branch: `native/kernel-x86_64-v0`
Base: `aced1b63b3da84398ba61c289cd5b24d13568649`

## Scope

本片在第二十八片 syscall 35 的基础上，构造真实跨 cluster 文件：`NEW.TXT` 先从 44 字节追加 `!` 和 512 字节填充，形成 `old_size=557`，再通过 syscall 35 缩短到 17 字节。随后创建 `REUSE.TXT` 并写入 512 字节，验证 truncate 释放的尾部 cluster 可被后续分配复用。第二次 QEMU 从同一 FAT16 磁盘冷启动，验证目录长度、FAT 链和文件内容持久化。

本片没有修改 `main` 分支，没有整分支合并，没有新增 syscall ABI 或 CPL3 测试后门。

## Root-cause evidence and fix

第一次跨 cluster 运行没有命中 marker 74。临时入口前哨的逐行串口证据如下：

```text
NORTHSTAR_FS_TRUNCATE_OK task=2 fd=1 old_size=45 new_size=17 released_tail_clusters=0 offset_clamped=1 persisted=1
NORTHSTAR_DEBUG_MARKER_74_ENTER task=2
NORTHSTAR_E820_MAP_READY ...
NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 ...
```

marker 75 出现后，同一个 QEMU 串口再次从 E820/BOOT 开始，说明不是 harness 丢失 marker，而是 marker 74 进入后发生 CPL0 栈溢出/三重故障导致 BIOS 重启。冷启动 marker 当时实际来自该异常重启后的第二次内核启动，并非 harness 的第二个独立 QEMU。没有出现 `NORTHSTAR_KERNEL_FAIL`，也没有出现旧的 `fs_fault_cleanup_state`。

marker 74 原先在巨大的 `emit_marker` match 栈帧中完成 `Volume::mount` 和两次 `open_file`，即使 task A 已使用 4 页 kernel stack，嵌套 FAT chain 校验的栈峰值仍然过大。最终修复为两个 `#[inline(never)]` 的单文件校验调用：分别验证 `NEW.TXT` 和 `REUSE.TXT`，每次调用独立完成 mount、open_file 和完整 FAT 链校验，再在小栈帧中比较起始 cluster。临时 marker 75 已删除，没有保留诊断字段。

## Implementation

- `File::start_cluster()` 提供只读起始 cluster accessor，仅用于真实 FAT 链复用验收。
- `verify_fat16_file()` 对指定文件执行真实 `Volume::mount`、`open_file` 和完整链校验，并检查目录长度。
- `verify_fat16_cross_cluster_reuse()` 分别验证 `NEW.TXT` 长度 17、`REUSE.TXT` 长度 512，并要求 `reuse.start_cluster == new.start_cluster + 1`。
- 用户态 FAT16 ABI 在 syscall 35 后创建 `REUSE.TXT`，使用 syscall 33 写入 512 字节 `0x52`，再通过 marker 74 触发内核真实校验。
- 冷启动目录枚举增加独立 entries=4 marker；首次启动的 entries=3 marker 保持不变。

## Dedicated QEMU evidence

命令：

```text
NORTHSTAR_QEMU_TIMEOUT=90s \
  sh kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

专用 harness 退出码为 `0`；两次独立 QEMU 均返回预期 `isa-debug-exit=33`。

首次启动关键串口 marker：

```text
NORTHSTAR_FS_TRUNCATE_OK task=2 fd=1 old_size=45 new_size=17 released_tail_clusters=0 offset_clamped=1 persisted=1
NORTHSTAR_FS_TRUNCATE_CROSS_CLUSTER_OK task=2 old_size=557 new_size=17 released_tail_clusters=1 fat_eoc=1 reused_cluster=1 persisted=1
NORTHSTAR_FS_USER_WRITE_OK task=2 create=exclusive append=1 readonly_denied=1 user_copy_before_io=1
NORTHSTAR_FS_FAULT_CLEANUP_OK task=2 descriptors=4 remaining=0
NORTHSTAR_FS_EXIT_CLEANUP_OK task=3 descriptors=1 remaining=0
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_list_open_writable_append_truncate_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
```

冷启动关键串口 marker：

```text
NORTHSTAR_FS_LIST_OK task=2 entries=4 init=1 probe=1 new=1 reuse=1 bad_address=1 oversized=1
NORTHSTAR_FS_TRUNCATE_COLD_OK task=2 file=NEW.TXT size=17 exact=1 released_tail_clusters_persisted=1 reuse_persisted=1
NORTHSTAR_FS_COLD_BOOT_READBACK_OK task=2 file=NEW.TXT exact=1
NORTHSTAR_FS_FAULT_CLEANUP_OK task=2 descriptors=4 remaining=0
NORTHSTAR_FS_EXIT_CLEANUP_OK task=3 descriptors=1 remaining=0
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_list_open_writable_append_truncate_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
```

这些 marker 共同证明：释放尾部 cluster 数量大于零、保留链最终为 EOC、释放 cluster 被后续文件复用、目录长度与链一致，并在冷启动后保持有效。首次启动还继续通过 descriptor isolation、fault containment 和 task 3 exit cleanup。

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

NORTHSTAR_QEMU_TIMEOUT=90s \
  bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
# exit 0
# Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

## Boundaries

本片真实 QEMU 已覆盖跨 cluster truncate 的尾部释放、EOC、后续 cluster 复用、冷启动目录和内容持久化。仍未覆盖真 SMP/跨 CPU 并发 truncate 与 write、分区卷、LFN、rename/delete、增长型 truncate、断电中途写入以及 ATA 介质损坏恢复。
