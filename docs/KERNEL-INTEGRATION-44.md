# KERNEL-INTEGRATION-44：FAT16 目录跨父目录移动

## 范围

第四十四片补齐 FAT16 目录跨父目录移动。目录移动保留目录 cluster chain 和目录项 metadata，只迁移父目录中的 LFN/短目录项，并同步更新被移动目录首簇中的 `..` 项。目录移动到自身子树被拒绝，避免形成目录树环。

本片不修改 `main.rs`，不新增 syscall，继续复用 syscall 36 的 rename ABI。

## 实现语义

- 源和目标父目录可以不同，目录名支持短名和 LFN 形式；
- 目标目录已存在时返回 `FileExists`；
- 目标父目录位于被移动目录子树内时返回 `UnsupportedOperation`；
- 迁移保留目录起始 cluster、FAT chain、目录内容和子树；
- 迁移后更新目录首簇的 `..` cluster，根目录父项使用 cluster 0；
- 源目录的 LFN slots 与短目录项标记为 `0xE5`；
- 目录首簇的 `.` 与 `..` 格式不正确时拒绝更新；
- 目录祖先遍历使用固定数组并由 `#[inline(never)]` helper 执行，控制 CPL0 栈深度。

新增 helper：

- `directory_parent_cluster_io`
- `directory_contains_cluster_io`
- `update_directory_parent_io`
- `move_directory_across_directories_io`

## 宿主回归

新增并更新目录跨父移动覆盖：

```text
bash kernel/northstar-kernel-x86_64/tests/run-fat16-tests.sh
44 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

覆盖内容：

- 非空目录从 `SUBDIR` 移到 `OTHER`；
- LFN 目录 `SOURCE/Nested Directory` 跨父移动到 `TARGET/Moved Nested Directory`；
- 子目录文件仍可通过新路径读回，cluster 不变；
- 旧路径不可访问；
- remount 后新路径仍可访问；
- 移动到自身子目录 `.../INNER/LOOP` 返回 `UnsupportedOperation`；
- 目标目录冲突仍返回 `FileExists`。

## 真实 CPL3 首启与冷启动

既有真实 CPL3 FAT16 ABI 流程已包含目录跨父路径：

1. 创建非空 `SUBDIR/RENAMED`；
2. 创建 `OTHER`；
3. 通过 syscall 36 将 `SUBDIR/RENAMED` 移动到 `OTHER/MOVED`；
4. 验证旧子文件路径失败、新目录路径下子文件可读；
5. 同一流程继续验证 LFN 文件跨父移动；
6. 冷启动验证移动后的 `OTHER/ARRIVED.TXT` 和旧路径缺失。

命令：

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

结果：首启与冷启动均到达 `NORTHSTAR_FAT16_USER_ABI_OK`，并输出：

```text
QEMU FAT16 CPL3 create/write/flush and exact cold-reboot readback passed
```

冷启动日志中的：

```text
NORTHSTAR_FS_CREATE_ERROR reason=FileExists
```

是既有重复创建负例的预期证据，不是失败；随后冷启动继续完成并到达最终 ABI marker。

## root-shell 与 native acceptance

root-shell：

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
```

结果：QMP/PS2、VGA、冷启动、磁盘拒绝、兼容构建和串口 shell 均通过。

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
bash -n kernel/northstar-kernel-x86_64/tests/run-fat16-tests.sh
bash -n kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
bash -n kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
git diff --check
```

## 变更文件

- `kernel/northstar-kernel-x86_64/src/fat16.rs`
- `kernel/northstar-kernel-x86_64/tests/fat16_tests.rs`
- `docs/KERNEL-INTEGRATION-44.md`

未修改 `kernel/northstar-kernel-x86_64/src/main.rs`，未新增 syscall，未整分支合并。
