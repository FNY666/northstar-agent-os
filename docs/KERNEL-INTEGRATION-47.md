# KERNEL-INTEGRATION-47：CPL3 LFN 目录同父重命名

## 范围

本片把 FAT16 LFN 目录同一父目录内重命名从宿主回归推进到真实 CPL3 ABI 流程。流程创建 `SUBDIR/LONGDIRXY`（源项为 LFN 目录），通过 syscall 36 重命名为 `SUBDIR/RENAMED1`，在新目录路径下创建并写入子文件，然后将该目录及子项继续移动到既有 `OTHER` 流程，保证冷启动 harness 的初始状态保持兼容。

这验证了：

- syscall 36 能处理 LFN 源目录的同父重命名；
- 重命名后的目录路径可以继续解析并创建子文件；
- 目录 cluster、子树和后续跨父移动不被同父 rename 破坏；
- 首启修改后的磁盘状态仍满足冷启动持久化流程。

未修改 `main.rs`，未改变 syscall ABI 编号。

## 根因定位过程

初版加入完整目录 rename、子项读回和跨父验证后，ELF 从既有 `9064 bytes / 3 pages` 增长为 `9576 bytes / 4 pages`，QEMU 在 `NORTHSTAR_ELF_RW_SEGMENT_OK` 后超时。随后压缩字符串和删除冗余检查仍为 4 页，因此按页布局约束收缩测试场景。

无子项的二分流程“创建目录 → syscall 36 同父 rename → 跨父移动目录”首启完整通过，证明 syscall 36 本身没有直接失败。恢复重命名后子文件创建后，首启仍通过而冷启动失败；冷启动日志显示旧流程状态中目标目录仍存在，说明首启没有把重命名目录移出 `SUBDIR`。最终恢复子项跨父移动后，首启和冷启动均通过。

关键二分日志：

- `/tmp/slice47-fat16-qemu-2.log`、`-3.log`：4 页布局超时；
- `/tmp/slice47-fat16-qemu-bisect-2.log`：仅 rename/目录移动首启通过，冷启动因状态不匹配失败；
- `/tmp/slice47-fat16-qemu-bisect-3.log`：重命名后子文件创建首启通过，冷启动仍暴露状态问题；
- `/tmp/slice47-fat16-qemu-final-candidate.log`：最终双启动通过。

## 验收证据

### 静态与宿主

- `x86_64-linux-gnu-as --64 src/user_task_a_fat16_abi.S`：通过。
- `sh tests/run-fat16-tests.sh`：`45 passed; 0 failed; 0 ignored`。
- `git diff --check`：提交前通过。

### 真实 CPL3 FAT16 首启/冷启动

命令：`NORTHSTAR_QEMU_TIMEOUT=90s sh tests/run-fat16-user-abi-qemu.sh`。

- 首启退出码 33；冷启动退出码 33。
- 首启和冷启动均出现 `NORTHSTAR_FAT16_USER_ABI_OK`。
- `INIT.ELF=9064 bytes`，`pages=3`。
- 首启和冷启动完整 marker 检查通过。
- 最终日志：`/tmp/slice47-fat16-qemu-final-candidate.log`。

### root-shell

命令：`NORTHSTAR_QEMU_TIMEOUT=90s sh tests/run-root-shell-qemu.sh`：通过。

日志：`/tmp/slice47-root-final.log`。

### native acceptance

命令：`NORTHSTAR_NATIVE_TEST_TIMEOUT=180 NORTHSTAR_QEMU_TIMEOUT=90s NORTHSTAR_NATIVE_LOG_DIR=/tmp/slice47-native-logs bash tests/run-native-suite.sh`。

结果：`34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios`。

日志：`/tmp/slice47-native-final.log`。

## 文件与提交边界

正式修改文件：

- `kernel/northstar-kernel-x86_64/src/user_task_a_fat16_abi.S`
- `docs/KERNEL-INTEGRATION-47.md`

保留第四十七片开始前备份直到提交前检查完成；不修改 `main.rs`，不整分支合并，独立提交到 `native/kernel-x86_64-v0`。
