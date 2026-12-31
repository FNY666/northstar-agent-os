# KERNEL-INTEGRATION-48：CPL3 根目录 LFN 目录创建与重复拒绝

## 范围

本片在不修改 `main.rs` 和 syscall ABI 的前提下，把 FAT16 LFN 目录创建接入真实 CPL3 用户流程。用户任务通过 syscall 38：

1. 首启在根目录创建 `LFN Directory`；
2. 立即再次创建同名目录，确认返回 `-17`（`FileExists`），不覆盖已有目录；
3. 冷启动在同一磁盘镜像上再次执行创建，确认持久化目录仍返回 `-17`。

该流程验证了长目录名经过用户指针复制、路径解析、LFN 目录项分配和 ATA 持久化后，CPL3 可观察到正确的独占创建语义。目录创建核心此前已有宿主覆盖，本片补齐真实 CPL3 LFN 名称路径和冷启动重复拒绝验证。

本片最终保持最小范围：不把尚未稳定通过 3 页 ELF 布局的 LFN 子项删除扩展混入提交。

## 根因定位与收敛

初始候选尝试把 LFN 目录的子项创建/删除和目录回收也放入同一用户 ELF。候选 ELF 从基线 `9064 bytes / 3 pages` 增长到 `9576 bytes / 4 pages`，QEMU 在既有 `NORTHSTAR_FS_LIST_OK` 后超时，未进入用户流程后续 marker。压缩字符串和分支后仍为 4 页，因此该方案未采用。

随后收窄到 3 页布局的最小功能，但第一次仍未通过。临时二分 marker 证明 syscall 38 前已进入新增代码、首次 syscall 38 后没有到达 marker；读取实现后确认新增路径写成 `SUBDIR/LFNDIR` 时，插入点早于既有 `SUBDIR` 创建，实际根因是父目录不存在并返回 `-2`，不是 LFN 核心或重复创建断言失败。改为根目录下真正的 LFN 名称 `LFN Directory` 后通过。临时 marker 已删除，未进入正式 diff。

中间未采用日志：

- `/tmp/slice48-fat16-qemu-lfn-directory.log`
- `/tmp/slice48-fat16-qemu-lfn-directory-v2.log`
- `/tmp/slice48-fat16-qemu-lfn-directory-v3.log`
- `/tmp/slice48-fat16-qemu-mkdir-bisect.log`

最终成功日志：`/tmp/slice48-fat16-qemu-lfn-directory-final.log`。

## 验收证据

### 静态检查

- `x86_64-linux-gnu-as --64 src/user_task_a_fat16_abi.S`：通过。
- `git diff --check`：通过。
- 最终 `INIT.ELF=9064 bytes`，`pages=3`。

### 真实 CPL3 首启/冷启动

命令：`NORTHSTAR_QEMU_TIMEOUT=90s sh tests/run-fat16-user-abi-qemu.sh`。

首启和冷启动均通过，最终输出：

- `NORTHSTAR_FAT16_USER_ABI_OK`；
- `QEMU FAT16 CPL3 create/write/flush and exact cold-reboot readback passed`；
- 首启根目录 LFN 目录创建成功，重复创建返回 `-17`；
- 冷启动同名创建继续返回 `-17`。

### 宿主 FAT16 回归

命令：`sh tests/run-fat16-tests.sh`。

结果：`45 passed; 0 failed; 0 ignored`。

日志：`/tmp/slice48-host-final.log`。

### root-shell

命令：`NORTHSTAR_QEMU_TIMEOUT=90s sh tests/run-root-shell-qemu.sh`：通过。

日志：`/tmp/slice48-root-final.log`。

### native acceptance

命令：`NORTHSTAR_NATIVE_TEST_TIMEOUT=180 NORTHSTAR_QEMU_TIMEOUT=90s NORTHSTAR_NATIVE_LOG_DIR=/tmp/slice48-native-logs bash tests/run-native-suite.sh`。

结果：`34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios`。

日志：`/tmp/slice48-native-final.log`。

## 提交边界

正式修改文件：

- `kernel/northstar-kernel-x86_64/src/user_task_a_fat16_abi.S`
- `docs/KERNEL-INTEGRATION-48.md`

未修改 `main.rs`，未提交备份目录、临时二分 marker 或中间日志。
