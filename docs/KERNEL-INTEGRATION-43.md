# KERNEL-INTEGRATION-43：FAT16 LFN 文件跨父目录移动

## 范围

第四十三片补齐 FAT16 跨父目录移动对长文件名（LFN）普通文件的支持。目录跨父移动仍保持 `UnsupportedOperation`，因为目录移动还需要同步维护目标目录 `..`、防止移动到自身子树并验证目录链语义，本片不扩大到该范围。

本片不修改 `main.rs`，不新增 syscall，继续复用 syscall 36 的 rename ABI。

## 实现语义

跨父目录移动现在支持：

- 源路径为 LFN 或短名 alias、目标路径为 LFN 或短名；
- 扫描源父目录时校验 LFN ordinal、checksum、ASCII 内容，并保存源 LFN 槽位置；
- 目标目录分配连续的 `LFN slots + short entry` 槽位；
- 目标短名 alias 按目标 LFN 重新计算；
- 复制文件属性、起始 cluster 和长度，不修改 FAT chain；
- 源 LFN 槽和短目录项全部标记为 `0xE5`；
- 目标已存在仍返回 `FileExists`，目录跨父移动仍返回 `UnsupportedOperation`；
- 源 LFN 名称与请求路径不匹配时返回 `FileNotFound`。

新增 `LfnSource` 和 `find_lfn_source_io`，使用固定上限 `MAX_LFN_ENTRIES=20` 的数组，helper 标记为 `#[inline(never)]`，避免把扫描和移动逻辑继续内联到 CPL0 深调用栈。

## 宿主回归

新增测试：

```text
moves_lfn_file_across_parent_directories_without_reallocating_chain
```

测试创建：

```text
SUBDIR/Northstar Cross Parent Source.txt
OTHER/Northstar Cross Parent Arrived.txt
```

并验证：

- 旧 LFN 路径不可打开；
- 新 LFN 路径可打开；
- 起始 cluster 不变；
- 内容 `LFN cross parent move payload` 完整一致；
- 目标目录 LFN 列举包含新名称；
- remount 后新路径仍可打开。

命令和结果：

```text
bash kernel/northstar-kernel-x86_64/tests/run-fat16-tests.sh
43 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

## 真实 CPL3 首启与冷启动

首启流程复用既有 `SUBDIR/Persisted LFN File.txt`，执行：

```text
SUBDIR/Persisted LFN File.txt
    -> OTHER/Arrived LFN File.txt
```

首启验证旧路径返回 `-2`，新路径可打开且 `fstat` 长度等于原 LFN 内容长度。随后继续既有 ABI 闸门并到达：

```text
NORTHSTAR_FAT16_USER_ABI_OK
```

冷启动使用相同 FAT16 镜像，验证 `OTHER/Arrived LFN File.txt` 可重新打开、长度正确，并验证旧路径仍返回 `-2`；随后冷启动流程到达最终 ABI marker。

命令：

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

结果：退出码 `0`，首启与冷启动均通过，日志包含两次：

```text
NORTHSTAR_FAT16_USER_ABI_OK ...
QEMU FAT16 CPL3 create/write/flush and exact cold-reboot readback passed
```

## CPL3 镜像页布局 checkpoint

首次加入完整 LFN 首启读回代码后，QEMU 真实证据显示：

```text
INIT.ELF=9576 bytes
NORTHSTAR_ELF_LOAD_OK ... pages=4
NORTHSTAR_FS_LIST_OK ...
NORTHSTAR_TASK_EXITED task=2
QEMU exited with status 124
```

第四十二片原 assembly 对照在同一 kernel 基线下通过，证明不是 FAT16 helper 本身在首启前损坏，而是用户 ABI 镜像跨过既有三页布局边界。修复方式是：

1. 移除第四十二片冷启动中重复的 `OTHER/ARRIVED.TXT` 读回块；
2. 将首启 LFN 内容校验压缩为真实的 rename、旧路径缺失、新路径 open、长度校验和 close；
3. 将列表计数跨 syscall 保存到用户可写 stat 缓冲，避免依赖 syscall 后的 caller-saved 状态。

修复后证据为：

```text
INIT.ELF=9064 bytes
NORTHSTAR_ELF_LOAD_OK ... pages=3
NORTHSTAR_FAT16_USER_ABI_OK ...
```

没有放宽 harness，也没有修改内核验收条件。

## root-shell 与 native acceptance

root-shell：

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
```

退出码 `0`，QMP/PS2、VGA、冷启动、磁盘拒绝、兼容构建和串口 shell 均通过。

完整 native acceptance：

```text
bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
```

结果：

```text
Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

## 静态检查

以下均通过：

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
- `docs/KERNEL-INTEGRATION-43.md`

未修改 `kernel/northstar-kernel-x86_64/src/main.rs`，未新增 syscall，未整分支合并。
