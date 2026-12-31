# KERNEL-INTEGRATION-46：FAT16 同父 LFN 重命名

## 范围

本片实现 FAT16 长文件名普通文件和目录在同一父目录内的正确重命名。跨父目录移动语义保持不变；目录重命名不改变目录 cluster，因此其子树、`.` 和 `..` 关系保持有效。

核心路径新增 `rename_within_directory_io`：解析并校验旧/新 leaf，校验旧 LFN 内容与目标冲突，删除旧 LFN/short entry，按新 LFN 所需 slot 数重新分配并写入 LFN 与 short entry，同时保留属性、起始 cluster 和文件长度。宿主回归覆盖 LFN 文件和 LFN 目录，包含 remount、内容和子路径验证。

CPL3 FAT16 ABI 流程新增真实同父 LFN 文件重命名：

- `SUBDIR/Long LFN Filename.txt` 重命名为 `SUBDIR/Renamed LFN Filename.txt`；
- 旧路径打开返回 `-2`；
- 新路径可打开并关闭；
- 删除新路径后继续验证目录 slot 回收流程。

## 变更文件

- `kernel/northstar-kernel-x86_64/src/fat16.rs`
- `kernel/northstar-kernel-x86_64/tests/fat16_tests.rs`
- `kernel/northstar-kernel-x86_64/src/user_task_a_fat16_abi.S`
- `docs/KERNEL-INTEGRATION-46.md`

未修改 `main.rs`。

## 验收证据

### 静态与宿主

- `x86_64-linux-gnu-as --64 src/user_task_a_fat16_abi.S -o /tmp/slice46-user_task_a_fat16_abi.o`：通过。
- `sh tests/run-fat16-tests.sh`：`45 passed; 0 failed; 0 ignored`。
- `git diff --check`：提交前通过。

### 真实 CPL3 FAT16 首启/冷启动

命令：`NORTHSTAR_QEMU_TIMEOUT=90s sh tests/run-fat16-user-abi-qemu.sh`。

- 首启退出码 33；冷启动退出码 33。
- 两次均出现 `NORTHSTAR_FAT16_USER_ABI_OK`。
- `INIT.ELF=9064 bytes`，`pages=3`，未突破既有 ELF 页布局。
- 首启和冷启动均通过完整 FAT16/CPL3 marker 检查；冷启动通过精确持久化回读。
- 日志：`/tmp/slice46-fat16-qemu-2.log`。

### root-shell

命令：`NORTHSTAR_QEMU_TIMEOUT=90s sh tests/run-root-shell-qemu.sh`：通过。覆盖 QMP PS/2 shell、VGA 输出、冷启动、满盘拒绝、缺盘 fail-closed、兼容构建和串口 shell。

日志：`/tmp/slice46-root-final.log`。

### native acceptance

命令：`NORTHSTAR_NATIVE_TEST_TIMEOUT=180 NORTHSTAR_QEMU_TIMEOUT=90s NORTHSTAR_NATIVE_LOG_DIR=/tmp/slice46-native-logs bash tests/run-native-suite.sh`。

结果：`34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios`。

日志：`/tmp/slice46-native-final.log`。

## 提交边界

本片保持独立提交，目标分支为 `native/kernel-x86_64-v0`；不修改 `main.rs`，不进行整分支合并。
