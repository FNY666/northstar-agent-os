# KERNEL-INTEGRATION-45：CPL3 LFN 目录跨父移动与冷启动持久化

## 范围

第四十五片把第四十四片的目录跨父移动接入真实 CPL3 FAT16 用户 ABI，覆盖 LFN 目录名、非空目录子树迁移、子文件跟随、旧路径缺失和冷启动持久化。未修改 syscall ABI 或 `main.rs`。

## 真实 CPL3 流程

用户态 ABI 现在执行：

1. 创建 LFN 目录 `SUBDIR/LONGDIRXY`；
2. 在目录内创建并写入 `CHILD.TXT`；
3. 创建目标父目录 `OTHER`；
4. 通过 syscall 36 将整个 LFN 目录移动到 `OTHER/ARRIVEDDIR`；
5. 从新目录路径 `OTHER/ARRIVEDDIR/CHILD.TXT` 继续移动子文件到 `OTHER/ARRIVED.TXT`；
6. 验证旧路径 `SUBDIR/LONGDIRXY/CHILD.TXT` 返回 `-2`，并读回目标文件内容；
7. 冷启动继续验证持久化文件和最终 ABI 闸门。

## 页布局 checkpoint

首次加入完整 LFN 目录路径和跨父移动代码后，真实 QEMU 证据为：

```text
INIT.ELF=9576 bytes
NORTHSTAR_ELF_LOAD_OK ... pages=4
NORTHSTAR_FS_LIST_OK ...
NORTHSTAR_TASK_EXITED task=2
QEMU exited with status 124
```

根因是用户 ABI ELF 越过既有三页布局边界，并非 FAT16 目录移动逻辑失败。修复方式是压缩 ABI 流程：移除不再必要的同父目录重复读回和重命名步骤，保留直接 LFN 目录跨父移动、子文件迁移和旧路径缺失断言。

修复后真实证据：

```text
INIT.ELF=9064 bytes
NORTHSTAR_ELF_LOAD_OK ... pages=3
NORTHSTAR_FAT16_USER_ABI_OK ...
NORTHSTAR_FAT16_USER_ABI_OK ...
QEMU FAT16 CPL3 create/write/flush and exact cold-reboot readback passed
```

首启和冷启动均通过，未放宽 harness，也未修改内核验收条件。冷启动中 `NORTHSTAR_FS_CREATE_ERROR reason=FileExists` 是既有重复创建负例的预期证据，随后流程正常完成。

## 回归结果

宿主 FAT16：

```text
bash kernel/northstar-kernel-x86_64/tests/run-fat16-tests.sh
44 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

真实 CPL3：

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

通过首启、冷启动、LFN 目录跨父移动、子文件读回和旧路径缺失检查。

root-shell：

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
```

完整 native acceptance：

```text
bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

## 静态检查

```text
RUSTFLAGS='-Dwarnings' cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml --target x86_64-unknown-none
x86_64-linux-gnu-as --64 kernel/northstar-kernel-x86_64/src/user_task_a_fat16_abi.S
bash -n kernel/northstar-kernel-x86_64/tests/run-fat16-tests.sh
bash -n kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
bash -n kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
git diff --check
```

## 变更文件

- `kernel/northstar-kernel-x86_64/src/user_task_a_fat16_abi.S`
- `docs/KERNEL-INTEGRATION-45.md`

未修改 `kernel/northstar-kernel-x86_64/src/main.rs`，未新增 syscall，未整分支合并。
