# KERNEL-INTEGRATION-40：FAT16 文件截断与追加写持久化

## 范围与语义

本片在既有 FAT16 多级子目录、LFN、seek、stat、pread、pwrite、rename、delete 和冷启动持久化能力之上，完成文件截断与跨 cluster 追加写的真实 CPL3 验收：

- 对已有两级路径 `SUBDIR/SUB2/FILE.TXT` 执行跨 cluster 追加写；
- 将文件从追加后的大小缩短到 17 字节，释放尾部 cluster 并保持首 cluster 内容；
- 再扩展到 557 字节，新增 540 字节全部补零；
- 冷重启后验证目录长度、原始前缀和全部补零区仍正确；
- 删除文件后验证空间回收、同路径重建以及最终缺失状态。

生产 FAT16 实现本片未修改；CPL3 流程位于 `user_task_a_fat16_abi.S`，宿主回归位于 `fat16_tests.rs`。没有修改 `main.rs`，没有新增 syscall，也没有改变既有 ABI。

## 首启流程

真实 CPL3 首启对 `SUBDIR/SUB2/FILE.TXT` 执行以下操作：

1. 创建并写入初始文本，随后追加 512 字节填充数据，跨越单 cluster 边界；
2. 关闭并重新打开文件，将长度 truncate 到 17；
3. 再次打开并扩展到 557，验证 `fstat == 557`；
4. 关闭后创建持久化文件和 LFN 文件，继续执行既有 rename、delete、目录和 descriptor cleanup 闸门。

宿主测试 `truncates_and_appends_two_level_subdirectory_files_across_clusters` 同时检查：追加后的 FAT 链跨 cluster、缩短后尾链为 EOC 且释放 cluster 为空、扩展区为零、remount 后删除成功、旧路径不可打开并可在同一路径重建。

## 冷启动验证

第二次 QEMU 启动复用首启写入的同一 FAT16 镜像。冷启动对 `SUBDIR/SUB2/FILE.TXT` 验证：

- `fstat` 长度为 `557`；
- 首 `17` 字节与首启原始文本完全一致；
- 随后的 `8 × 64 + 28 = 540` 字节全部为零；
- 删除后同路径可重建；重建文件可再次打开；最终删除后 `open` 返回 `-2`；
- 其他多级目录持久化文件和 LFN 文件仍可读回。

最终串口成功证据包括：

```text
NORTHSTAR_FS_SUBDIR_PATH_OK task=2 create=1 write=1 read=1 rename=1 delete=1 missing_dir=-2 missing_file=-2 parent_chain=1
NORTHSTAR_FAT16_USER_ABI_OK ...
NORTHSTAR_FS_SUBDIR_PATH_COLD_OK task=2 file=SUBDIR/PERSIST.TXT bytes=36 exact=1 missing_dir=-2 persisted=1
NORTHSTAR_FAT16_USER_ABI_OK ...
QEMU FAT16 CPL3 create/write/flush and exact cold-reboot readback passed
```

## 失败定位与修复证据

开发过程中曾出现冷启动流程失败。逐段日志定位确认：

- 文件已成功打开，`fstat` 已得到 `557`；
- 首 17 字节、8 个 64 字节零区和最后 28 字节零区均已通过；
- 剩余失败不是数据损坏，而是测试断言错误：冷启动删除后，流程先按要求重建了同一路径，却立即错误地断言该路径应返回 `-2`；
- 正确语义是：重建后先验证再次 `open` 成功，再执行第二次删除，最后验证 `open == -2`。

该修正只调整了 CPL3 验证顺序，没有增加诊断字段或修改生产 FAT16 逻辑。临时诊断 marker 已全部清理。

## 宿主 FAT16 回归

执行：

```text
bash kernel/northstar-kernel-x86_64/tests/run-fat16-tests.sh
```

结果：

```text
40 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

## 真实 QEMU 验收

FAT16 CPL3 首启/冷启动：

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

首启和冷启动均通过，成功输出上述 `NORTHSTAR_FS_SUBDIR_PATH_OK`、`NORTHSTAR_FS_SUBDIR_PATH_COLD_OK`、两次 `NORTHSTAR_FAT16_USER_ABI_OK` 以及 exact cold-reboot readback marker。

root-shell 回归：

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
```

退出码为 `0`。QMP/PS2 键盘、VGA、同盘冷启动、完整 FAT16 拒绝、缺盘拒绝和串口 shell 流程均通过。

## Native acceptance

执行：

```text
bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
```

结果：

```text
Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

## 静态检查

以下检查通过：

```text
x86_64-linux-gnu-as --64 kernel/northstar-kernel-x86_64/src/user_task_a_fat16_abi.S
git diff --check
```

本片未修改 `main.rs`，未新增 syscall，未整分支合并。

## 变更文件

- `kernel/northstar-kernel-x86_64/src/user_task_a_fat16_abi.S`
- `kernel/northstar-kernel-x86_64/tests/fat16_tests.rs`
- `docs/KERNEL-INTEGRATION-40.md`
