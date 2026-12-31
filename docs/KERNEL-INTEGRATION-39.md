# KERNEL-INTEGRATION-39：FAT16 子目录内长文件名与删除回收

## 范围

本片验证既有 FAT16 LFN 实现在子目录中的完整生命周期。覆盖内容包括创建、写入、按长名打开、读取、删除、删除后的目录槽复用，以及冷重启后的长名读取。

生产实现继续使用 `resolve_parent_directory_io` 解析父目录，使用目录 cluster 链查找连续目录槽。删除路径通过 `mark_lfn_prefix` 同时回收长名槽和短名槽。创建、打开、删除和目录枚举没有新增 syscall，也没有修改 `main.rs`。

CPL3 测试使用以下仍超过 8.3 名称范围的长名：

- `SUBDIR/Long LFN Filename.txt`
- `SUBDIR/Reused LFN File.bin`
- `SUBDIR/Persisted LFN File.txt`

路径长度保持在现有 `read_user_path` 的 32 字节 ABI 上限内。此前使用的 `SUBDIR/Long Subdirectory Filename.txt` 长度超过该上限，会在用户路径拷贝阶段被拒绝，未进入 FAT16。该定位通过串口日志和阶段 marker 完成，未修改 ABI 上限或添加诊断字段。

## 首启 CPL3 流程

用户任务在 `SUBDIR` 中创建 `Long LFN Filename.txt`，保存 syscall 返回的实际 descriptor，写入并关闭文件。随后按长名重新打开并读取，逐字节比较写入内容。

测试删除该文件，再次按旧长名打开并要求返回 `-2`。然后创建并删除 `Reused LFN File.bin`，验证被删除的 LFN 连续目录槽可以再次用于后续创建。最后创建 `Persisted LFN File.txt`，写入持久化内容并关闭。

成功路径复用既有报告 marker。首启串口包含：

```text
NORTHSTAR_FS_SUBDIR_PATH_OK task=2 create=1 write=1 read=1 rename=1 delete=1 missing_dir=-2 missing_file=-2 parent_chain=1
NORTHSTAR_FAT16_USER_ABI_OK ...
```

## 冷启动流程

第二次 QEMU 启动复用同一 FAT16 镜像。测试按长名打开 `SUBDIR/Persisted LFN File.txt`，保存实际返回的 descriptor，读取并精确比较持久化内容，再关闭 descriptor。

首启和冷启动都保持既有缺失路径检查和 fault cleanup 流程。冷启动串口包含：

```text
NORTHSTAR_FS_SUBDIR_PATH_COLD_OK task=2 file=SUBDIR/PERSIST.TXT bytes=36 exact=1 missing_dir=-2 persisted=1
NORTHSTAR_FAT16_USER_ABI_OK ...
```

## 宿主 FAT16 回归

执行：

```text
bash kernel/northstar-kernel-x86_64/tests/run-fat16-tests.sh
```

结果：`40 passed; 0 failed; 0 ignored`。

新增测试 `supports_lfn_create_list_open_delete_and_nested_cold_mount` 覆盖子目录 LFN 创建、列举、按长名打开、删除、旧名不可见、目录槽复用和重新 mount 后的长名状态。

## 真实 QEMU 验收

执行：

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

结果：退出码 `0`。首启和冷启动均通过，最终 ABI marker 出现两次。首启包含 `NORTHSTAR_FS_SUBDIR_PATH_OK`，冷启动包含 `NORTHSTAR_FS_SUBDIR_PATH_COLD_OK`。两次启动均有 descriptor fault cleanup 和 task exit 记录。

执行 root-shell 回归：

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
```

结果：退出码 `0`。

## Native acceptance

执行：

```text
NORTHSTAR_NATIVE_TEST_TIMEOUT=180 NORTHSTAR_QEMU_TIMEOUT=90s \
  bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
```

结果：

```text
Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

其中 `run-fat16-tests.sh` 通过，`run-fat16-user-abi-qemu.sh` 和 `run-root-shell-qemu.sh` 均通过。

## 静态检查

以下检查通过：

```text
RUSTFLAGS='-Dwarnings' cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml --target x86_64-unknown-none
x86_64-linux-gnu-as --64 kernel/northstar-kernel-x86_64/src/user_task_a_fat16_abi.S
bash -n kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
bash -n kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
git diff --check
```

## 变更文件

- `kernel/northstar-kernel-x86_64/src/user_task_a_fat16_abi.S`
- `kernel/northstar-kernel-x86_64/tests/fat16_tests.rs`
- `docs/KERNEL-INTEGRATION-39.md`
