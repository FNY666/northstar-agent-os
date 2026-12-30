# KERNEL-INTEGRATION-37：FAT16 文件截断与追加写

## 范围与语义

本片在既有 FAT16 路径解析、writable reopen、seek、stat、pwrite、rename、delete 和多级子目录能力之上，完成并验收文件 truncate 与 append：

- `truncate(path, new_size)` 缩短文件时释放尾部 cluster，并将 FAT 链尾重新置为合法 EOC；
- 扩大文件时分配所需 cluster，并将新增区域补零；失败路径沿用现有回滚语义；
- writable reopen 后通过 seek 到文件尾，再用 write 做追加写，追加可跨 cluster 边界；
- 两级路径 `SUBDIR/SUB2/FILE.TXT` 与根目录文件使用同一 syscall ABI；
- 同名 create、缺失父目录/文件路径继续返回既有错误；
- 首次启动写入的数据在同一 FAT16 镜像冷启动后仍可读回。

本片没有修改 `main.rs`，没有新增 syscall，也没有改变现有 ABI 编号。新增 CPL3 流程遵守现有 descriptor 语义：writable descriptor 不能通过 read syscall 读数据，因此扩展后先关闭 writable fd，再以只读方式 reopen，随后 seek 到 17 并读回 540 字节补零区。

## 新增测试

宿主测试新增 `truncates_and_appends_two_level_subdirectory_files_across_clusters`，覆盖：

1. 创建 `SUBDIR/SUB2/FILE.TXT`，重复 create 被拒绝，缺失父目录被拒绝；
2. 写入初始内容并在文件尾追加 512 字节，跨 cluster 边界完成；
3. truncate 到 17 字节，确认尾部 cluster 被释放且 FAT 链尾为合法 EOC；
4. 扩展到 557 字节，确认新增 540 字节全为零；
5. 再次检查目录项长度和链状态，并验证多级路径行为。

真实 CPL3 用户镜像在 `user_task_a_fat16_abi.S` 中覆盖同一流程，并在流程后继续执行既有多级 rename/delete、冷启动持久化和 fault/descriptor cleanup 闸门。

## 失败定位与修复证据

开发中第一次 QEMU 失败并非 ATA 故障：串口到达既有多级路径冷启动 marker，随后 task 正常退出，最终 marker 未产生，退出码 124 是 harness 等待退出码 33 超时的结果。

通过逐段定位确认了两个用户态测试问题：

1. 新增流程曾错误地把 seek syscall 30 写成 61，第一次串口明确出现 `NORTHSTAR_SYSCALL_REJECTED unsupported_number`；修正为 30 后该错误消失。
2. 扩展后的验证曾直接在 writable descriptor 上调用 read；现有 ABI 对 writable descriptor 返回 `ABI_NOT_WRITABLE`。修复为 close writable fd、只读 reopen 后再 seek/read。

定位过程中还曾临时调用既有 marker 74；该 marker 专门验证根目录 `NEW.TXT` 的跨 cluster 复用，嵌套流程已经删除/重命名该文件，因此串口明确出现 `NORTHSTAR_KERNEL_FAIL fat16_cross_cluster_chain_reuse`。该调用及所有临时 marker 均已移除，最终差异中没有诊断 marker。

## 宿主回归

```text
bash kernel/northstar-kernel-x86_64/tests/run-fat16-tests.sh
39 passed; 0 failed; 0 ignored
```

新增测试在输出中为：

```text
test truncates_and_appends_two_level_subdirectory_files_across_clusters ... ok
```

## 真实 QEMU 验收

### FAT16 CPL3 用户 ABI 双启动

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

首启与同一镜像冷启动均通过，串口包含：

```text
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_list_open_writable_append_truncate_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
QEMU FAT16 CPL3 create/write/flush and exact cold-reboot readback passed
```

首启同时保留既有 `NORTHSTAR_FS_SUBDIR_PATH_OK`、`NORTHSTAR_FS_MKDIR_OK`、`NORTHSTAR_FS_USER_WRITE_OK` 与 fault/descriptor cleanup 证据；冷启动包含 `NORTHSTAR_FS_SUBDIR_PATH_COLD_OK`、`NORTHSTAR_FS_DELETE_COLD_OK` 和 `NORTHSTAR_FS_MKDIR_COLD_OK`。

### root-shell 双启动回归

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
```

通过真实 QMP/PS2 键盘、VGA、同盘冷启动、完整 FAT16 拒绝、缺盘拒绝和串口 shell 回归。

## 完整验收

```text
RUSTFLAGS='-Dwarnings' cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml --target x86_64-unknown-none
PASS

git diff --check
PASS

bash -n kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
PASS
bash -n kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
PASS

NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

## 变更文件

- `kernel/northstar-kernel-x86_64/src/user_task_a_fat16_abi.S`
- `kernel/northstar-kernel-x86_64/tests/fat16_tests.rs`
- `docs/KERNEL-INTEGRATION-37.md`

未修改 `kernel/northstar-kernel-x86_64/src/main.rs`，未新增 syscall，未整分支合并。
