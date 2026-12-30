# KERNEL-INTEGRATION-33：FAT16 根目录目录创建 syscall

## 范围

第三十三片实现 FAT16 根目录子目录创建 syscall，编号为 `38`。本片只创建根目录中的子目录，不实现第三十四片的 `SUBDIR/FILE.TXT` 路径解析。

## 实现

- 新增 `Volume::create_directory_io` 与 `CachedVolume::create_directory`。
- 仅接受单段 FAT16 8.3 名称。
- 扫描固定根目录中的所有有效目录项；普通文件或目录同名均返回 `FileExists`，映射为用户态 `-17`。
- 分配一个空闲 cluster，并将 FAT 两份副本提交为 EOC。
- 初始化目录首 cluster：
  - `.`：属性 `0x10`，起始 cluster 指向新目录，长度为零；
  - `..`：属性 `0x10`，起始 cluster 为 `0`，表示 FAT16 固定根目录父目录，长度为零。
- 根目录目录项属性为 `0x10`，起始 cluster 指向新目录，长度为零。
- 目录数据或根目录项写入失败时调用 FAT 回滚，释放已分配 cluster。
- FAT 分配/提交路径保持 `#[inline(never)]`，避免扩大 CPL0 栈深度。

## syscall 与用户态验收

新增 syscall `38`。测试用户态首启流程：

1. `mkdir("SUBDIR")` 成功；
2. 再次创建同名目录返回 `-17`；
3. 通过测试专用内核验证根目录项属性、FAT EOC、`.` 和 `..`；
4. 发出 `NORTHSTAR_FS_MKDIR_OK`。

冷启动流程再次尝试 `mkdir("SUBDIR")`，确认持久化目录仍存在且重名返回 `-17`，发出 `NORTHSTAR_FS_MKDIR_COLD_OK`。

## QEMU 证据

专用命令：

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

关键首启 marker：

```text
NORTHSTAR_FS_MKDIR_OK task=2 dir=SUBDIR attr=0x10 dot=1 dotdot=1 parent=0 persisted=1 duplicate=-17
```

关键冷启动 marker：

```text
NORTHSTAR_FS_MKDIR_COLD_OK task=2 dir=SUBDIR attr=0x10 dot=1 dotdot=1 persisted=1 duplicate=-17
```

最终 QEMU 结果：

```text
QEMU FAT16 CPL3 create/write/flush and exact cold-reboot readback passed
```

## 回归结果

```text
RUSTFLAGS='-Dwarnings' cargo check --target x86_64-unknown-none   PASS
sh -n kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh   PASS
x86_64-linux-gnu-as --64 .../user_task_a_fat16_abi.S   PASS
git diff --check   PASS

Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

native acceptance 中的 FAT16 宿主套件为 `35 passed, 0 failed`，专用 `run-fat16-user-abi-qemu` 首启/冷启动双启动通过。

## 非本片范围

当前文件打开、读写、枚举等 syscall 仍使用固定根目录语义；`SUBDIR/FILE.TXT` 路径解析留待第三十四片。
