# KERNEL-INTEGRATION-49：真实 CPL3 LFN 空目录删除与同名重建

## 范围

本片在不修改 `main.rs` 和既有 syscall ABI 的前提下，把 FAT16 LFN 空目录删除与同名重建接入真实 CPL3 用户流程。用户任务通过 syscall 37 和 syscall 38：

1. 首启创建根目录 `LFN Directory`；
2. 删除该空 LFN 目录，要求返回成功；
3. 立即以同一长名重建目录，要求返回成功；
4. 冷启动在同一磁盘镜像上再次创建同名目录，要求返回 `-17`（`FileExists`），证明重建结果已持久化。

该流程验证了 CPL3 用户指针路径经过 FAT16 LFN 解析、空目录检查、目录项回收、cluster 回收以及同名目录重新分配后的真实持久化语义。宿主 FAT16 测试此前已覆盖空目录删除与重建原语，本片补齐真实 CPL3 ABI 首启/冷启动路径。

## 页布局根因定位与最终收敛

初始删除/重建候选把独立首启、冷启动分支直接叠加到第四十八片流程后，使 `INIT.ELF` 从 `9064 bytes / 3 pages` 增长到 `9576 bytes / 4 pages`。QEMU 日志在既有 `NORTHSTAR_FS_LIST_OK` 后超时，未进入用户态后续 marker；因此不能把该版本视为 syscall 功能失败。

对 linker 产物做精确检查后定位到代码页边界：

- 基线 `.text=0x1fed`，距离 `0x2000` 仅 19 字节；
- 直接新增删除/重建路径后 `.text` 越过 `0x2000`，代码页从 2 页变为 3 页；
- 加上 writable data 页后 loader 报 4 页并超时。

最终采用最小收敛方案：首启创建成功或冷启动已有目录时共用删除后重建尾路径，消除重复分支；同时将入口两个等价的正整数装载改为 32 位零扩展形式，回收 4 字节。最终产物恢复为：

- `.text=0x1fff`；
- `INIT.ELF=9064 bytes`；
- `NORTHSTAR_ELF_LOAD_OK ... segments=2 pages=3`。

未放宽 QEMU timeout，未修改 `main.rs`，未保留临时 marker。

失败日志保留为：`/tmp/slice49-fat16-qemu-lfn-directory-delete.log`。
最终成功日志：`/tmp/slice49-fat16-qemu-final.log`。

## 验收证据

### 静态检查

- `x86_64-linux-gnu-as --64 src/user_task_a_fat16_abi.S`：通过。
- `git diff --check`：通过。
- 精确 ELF 链接检查：`.text=0x1fff`、`ELF_BYTES=9064`。
- 最终 QEMU loader：`segments=2 pages=3 bytes=9064`。

### 真实 CPL3 首启/冷启动

命令：`NORTHSTAR_QEMU_TIMEOUT=90s sh tests/run-fat16-user-abi-qemu.sh`。

首启和冷启动均通过，日志证明：

- 首启加载 `INIT.ELF bytes=9064`，`pages=3`；
- 首启完整执行并完成 `NORTHSTAR_FAT16_USER_ABI_OK`；
- 首启删除空 `LFN Directory` 后同名重建成功；
- 冷启动同名创建返回 `-17`，随后完整执行并再次完成 `NORTHSTAR_FAT16_USER_ABI_OK`；
- 最终输出：`QEMU FAT16 CPL3 create/write/flush and exact cold-reboot readback passed`。

### 宿主 FAT16 回归

命令：`sh tests/run-fat16-tests.sh`。

结果：`45 passed; 0 failed; 0 ignored`。

日志：`/tmp/slice49-host-final.log`。

### root-shell

命令：`NORTHSTAR_QEMU_TIMEOUT=90s sh tests/run-root-shell-qemu.sh`。

结果：通过，覆盖 VGA/PS2 shell、FAT16 冷启动、容量拒绝、缺盘拒绝和兼容 shell 路径。

日志：`/tmp/slice49-root-final.log`。

### native acceptance

命令：`NORTHSTAR_NATIVE_TEST_TIMEOUT=180 NORTHSTAR_QEMU_TIMEOUT=90s NORTHSTAR_NATIVE_LOG_DIR=/tmp/slice49-native-logs bash tests/run-native-suite.sh`。

结果：`34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios`。

日志：`/tmp/slice49-native-final.log`；场景日志目录：`/tmp/slice49-native-logs`。

## 提交边界

正式修改文件：

- `kernel/northstar-kernel-x86_64/src/user_task_a_fat16_abi.S`
- `docs/KERNEL-INTEGRATION-49.md`

未修改 `main.rs`，未提交备份目录、临时 marker 或中间构建产物。
