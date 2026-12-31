# KERNEL-INTEGRATION-42：FAT16 跨父目录普通文件移动与冷启动持久化

## 范围与安全边界

第四十二片在第四十一片同父目录重命名基础上，实现跨父目录的普通 8.3 文件移动。移动复用 syscall 36，不新增 syscall，不修改 `main.rs`。

本片明确采用最小且可验证的语义：

- 支持普通 8.3 文件在不同父目录之间移动；
- 目标目录项写入新名称后，源目录项标记为删除；
- 保留文件起始 cluster、完整 FAT 链、长度和数据内容；
- 运行时打开 descriptor 的目录项位置同步到目标目录项；
- 已存在目标返回 `FileExists`，不覆盖目标；
- 跨父目录移动目录返回 `UnsupportedOperation`，不尝试本片未验证的 `..` 回写、子树环检测和目录链迁移；
- LFN 跨父目录移动返回 `UnsupportedOperation`，避免留下未迁移的 LFN 槽；同父目录既有短名目录/文件重命名语义保持不变。

## 核心实现

新增 `move_file_across_directories_io`：

1. 解析旧、新路径的父目录 cluster；
2. 对跨父操作要求旧、新叶子均为短 8.3 名；
3. 查找并校验源目录项，目录属性直接拒绝；
4. 检查目标不存在并取得目标目录的空闲槽；
5. 复制源目录项的属性、起始 cluster、长度和其他元数据，仅替换目标短名；
6. 先写目标目录项，再将源目录项标为 `0xE5`；
7. 如果删除源目录项写失败，尝试恢复目标目录原始 sector，避免留下重复可见条目；
8. 返回新的目录项位置，使 syscall 层同步更新打开 descriptor 的目录项和短名。

文件 FAT 链没有被重新分配或改写。

## 宿主回归

新增测试 `moves_a_file_across_parent_directories_without_reallocating_its_chain`，覆盖：

1. 创建 `SUBDIR`、`OTHER` 和 `SUBDIR/MOVED.TXT`；
2. 写入 `cross parent move payload`；
3. 移动到 `OTHER/ARRIVED.TXT`；
4. 确认旧路径返回 `FileNotFound`；
5. 新路径内容逐字节一致；
6. 新旧文件起始 cluster 相同，证明没有重新分配数据链；
7. 目录跨父移动返回 `UnsupportedOperation`。

执行：

```text
bash kernel/northstar-kernel-x86_64/tests/run-fat16-tests.sh
```

结果：

```text
42 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

## 真实 CPL3 首启与冷启动

真实用户态流程在既有目录重命名验证之后执行：

首启：

1. 创建 `OTHER`；
2. 将已经位于 `SUBDIR/RENAMED/CHILD.TXT` 的普通文件移动到 `OTHER/ARRIVED.TXT`；
3. 验证旧路径返回 `-2`；
4. 通过新路径读回并比较原内容；
5. 在成功 marker 之前完成全部检查。

冷启动复用同一 FAT16 镜像：

1. 通过 `OTHER/ARRIVED.TXT` 打开并读回原内容；
2. 确认旧路径 `SUBDIR/MOVED/CHILD.TXT` 返回 `-2`；
3. 随后继续既有冷启动持久化、删除和 descriptor cleanup 闸门。

执行：

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

结果：退出码 `0`。首启和冷启动均到达：

```text
NORTHSTAR_FS_SUBDIR_PATH_OK ...
NORTHSTAR_FAT16_USER_ABI_OK ...
NORTHSTAR_FS_SUBDIR_PATH_COLD_OK ...
NORTHSTAR_FAT16_USER_ABI_OK ...
QEMU FAT16 CPL3 create/write/flush and exact cold-reboot readback passed
```

开发中首轮冷启动曾因复用第四十一片的旧路径断言而提前退出：日志显示首启已完成并输出 ABI marker，冷启动在 `FS_SEEK_OK` 后仍查找已被移动的旧路径。修正为验证 `OTHER/ARRIVED.TXT` 并保留旧路径 `-2` 断言后，双启动通过；未修改 harness 放宽条件。

## root-shell 与 native acceptance

root-shell 回归：

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
```

结果：退出码 `0`，shell、QMP/PS2、VGA、冷启动、FAT16 拒绝和串口 shell 场景通过。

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
x86_64-linux-gnu-as --64 kernel/northstar-kernel-x86_64/src/user_task_a_fat16_abi.S
bash -n kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
bash -n kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
git diff --check
```

## 变更文件

- `kernel/northstar-kernel-x86_64/src/fat16.rs`
- `kernel/northstar-kernel-x86_64/src/user_task_a_fat16_abi.S`
- `kernel/northstar-kernel-x86_64/tests/fat16_tests.rs`
- `docs/KERNEL-INTEGRATION-42.md`

未修改 `kernel/northstar-kernel-x86_64/src/main.rs`，未新增 syscall，未整分支合并。
