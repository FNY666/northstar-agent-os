# KERNEL-INTEGRATION-41：FAT16 非空子目录重命名与冷启动持久化

## 范围与功能选择

第四十一片选择补齐路线中明确缺失的 FAT16 真功能：目录重命名。此前第三十五片已实现任意深度目录创建和路径解析，第四十片已经覆盖 `SUBDIR/SUB2` 建目录及冷启动读回；重复增加“子目录内建子目录”不会形成新的能力。因此本片实现并验收同一父目录内的 8.3 子目录重命名。

语义如下：

- syscall 36 现在可重命名普通文件或目录；
- 目录重命名只修改父目录项的短名，不修改目录起始 cluster、`.`、`..`、FAT 链或子树内容；
- 非空目录可以重命名，目录下已有文件通过新路径继续可见；
- 目标名称已存在时返回 `FileExists`，不覆盖目标；
- 跨父目录迁移不是本片语义，明确返回 `UnsupportedOperation`，避免把“只改名称”错误伪装成移动操作；
- 不修改 syscall ABI，不修改 `main.rs`，不引入递归删除或目录移动。

## 核心实现

`rename_file_io` 现在使用统一目录项查找而不是只查普通文件：

1. 解析旧、新路径的父目录；
2. 要求两个父目录 cluster 相同，否则返回 `UnsupportedOperation`；
3. 允许源目录项属性为普通文件或目录；
4. 检查新名称不存在，目录目标也视为冲突；
5. 读取并校验原目录项后只替换 11 字节 FAT 8.3 短名；
6. 原目录项的属性保持不变，目录 cluster 链和子目录内容不触碰。

路径解析、目录链扫描和目录项写入继续沿用已有独立 helper 与 CPL0 栈深度控制。

## 宿主回归

新增测试 `renames_nonempty_nested_directory_without_moving_its_subtree`，覆盖：

1. 创建 `SUBDIR/SUB2` 和其中的 `CHILD.TXT`；
2. 写入并读回子文件；
3. 将非空目录重命名为 `SUBDIR/RENAMED`；
4. 确认旧路径 `SUBDIR/SUB2/CHILD.TXT` 不存在；
5. 通过 `SUBDIR/RENAMED/CHILD.TXT` 读回完全相同内容；
6. 已存在目录目标返回 `FileExists`；
7. 跨父目录目标返回 `UnsupportedOperation`。

执行：

```text
bash kernel/northstar-kernel-x86_64/tests/run-fat16-tests.sh
```

结果：

```text
41 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

## 真实 CPL3 首启与冷启动

`user_task_a_fat16_abi.S` 在既有 FAT16 流程的成功 marker 之前执行：

首启：

1. 创建 `SUBDIR/MOVED`；
2. 创建并写入 `SUBDIR/MOVED/CHILD.TXT`；
3. 使用 syscall 36 将目录重命名为 `SUBDIR/RENAMED`；
4. 验证旧子文件路径返回 `-2`；
5. 从 `SUBDIR/RENAMED/CHILD.TXT` 读回并逐字节比较原内容。

冷启动复用同一 FAT16 镜像：

1. 从 `SUBDIR/RENAMED/CHILD.TXT` 读回相同内容；
2. 确认 `SUBDIR/MOVED/CHILD.TXT` 返回 `-2`；
3. 随后才输出既有冷启动成功 marker。

执行：

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

退出码为 `0`，首启和冷启动均通过，日志包含：

```text
NORTHSTAR_FS_SUBDIR_PATH_OK ...
NORTHSTAR_FAT16_USER_ABI_OK ...
NORTHSTAR_FS_SUBDIR_PATH_COLD_OK ...
NORTHSTAR_FAT16_USER_ABI_OK ...
QEMU FAT16 CPL3 create/write/flush and exact cold-reboot readback passed
```

目录重命名流程位于成功 marker 之前，任一步失败都会走用户态失败路径而不会伪造通过标记。

## root-shell 与 native acceptance

root-shell 回归：

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
```

结果：通过，退出码 `0`。既有 shell、QMP/PS2、VGA、冷启动、FAT16 拒绝和串口 shell 场景无回归。

完整 native acceptance：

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
RUSTFLAGS='-Dwarnings' cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml --target x86_64-unknown-none
Finished `dev` profile

x86_64-linux-gnu-as --64 kernel/northstar-kernel-x86_64/src/user_task_a_fat16_abi.S
git diff --check
bash -n kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
bash -n kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
```

开发中宿主测试曾有一次断言错误：把跨父目录目标误期望为 `FileExists`；日志显示实现正确返回 `UnsupportedOperation`。测试已改为同父目录冲突断言，并额外保留跨父目录拒绝断言，随后宿主测试 41/41 通过。没有保留临时诊断 marker。

## 变更文件

- `kernel/northstar-kernel-x86_64/src/fat16.rs`
- `kernel/northstar-kernel-x86_64/src/user_task_a_fat16_abi.S`
- `kernel/northstar-kernel-x86_64/tests/fat16_tests.rs`
- `docs/KERNEL-INTEGRATION-41.md`

未修改 `kernel/northstar-kernel-x86_64/src/main.rs`，未新增 syscall，未整分支合并。
