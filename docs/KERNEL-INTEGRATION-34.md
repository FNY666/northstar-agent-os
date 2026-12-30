# KERNEL-INTEGRATION-34：FAT16 一层子目录路径解析

## 范围

第三十四片在第三十三片根目录 `SUBDIR` 创建能力之上，实现一层 FAT16 路径 `SUBDIR/FILE.TXT`。本片不扩展为多级目录，也不改变现有 syscall ABI。

路径模型为：

- `NAME.EXT`：固定 FAT16 根目录；
- `DIR/NAME.EXT`：根目录下一级子目录；
- 空段、多级路径和非法 8.3 段名拒绝；
- 语法合法但父目录不存在、或子目录文件不存在，返回 `FileNotFound`（用户态为 `-2`）。

## 实现

- `fat16.rs` 新增 `path_parts`，统一解析单段根路径和两段子目录路径。
- 新增 `directory_chain_io`，从目录起始 cluster 沿 FAT 链扫描子目录，校验 cluster 越界、环、坏链和最大链长。
- 新增 `find_directory_file_io` 与 `find_directory_slot_io`，统一扫描根目录固定区域及子目录 cluster 链内的目录项。
- 新增 `find_directory_cluster_io`，解析根目录下一级目录并确认目录属性。
- `open_file_io`、`create_file_io`、`rename_file_io`、`delete_file_io` 接入统一父目录解析。
- 子目录文件的 `File.directory_lba` 与 `directory_offset` 指向真实子目录目录项，因此现有写入、长度更新、重命名和删除清理路径可以复用。
- `validate_file_record_io` 允许根目录区域或合法 data cluster 区域的目录项，保持目录项更新前的链校验。
- FAT 链校验、分配和目录扫描的关键路径保持拆分 helper 与 `#[inline(never)]` 栈纪律。
- `read_user_path` 缓冲扩大到 32 字节，以容纳本片一层路径；ABI 编号和参数布局不变。

## 用户态真实流程

首启 CPL3 流程通过 `SUBDIR/INNER.TXT` 完成：

1. 创建子目录文件；
2. 写入并读回精确内容；
3. 将其重命名为 `SUBDIR/RENAMED.TXT`；
4. 验证旧路径不存在；
5. 删除重命名文件并验证删除后不存在；
6. 创建并写入 `SUBDIR/PERSIST.TXT`；
7. 验证 `MISSING/FILE.TXT` 和缺失子目录文件返回 `-2`。

冷启动使用同一 FAT16 镜像重新启动，读取 `SUBDIR/PERSIST.TXT` 并逐字节校验内容，同时再次校验缺失路径错误。

## QEMU 证据

专用命令：

```text
bash kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

首启关键 marker：

```text
NORTHSTAR_FS_SUBDIR_PATH_OK task=2 create=1 write=1 read=1 rename=1 delete=1 missing_dir=-2 missing_file=-2 parent_chain=1
```

冷启动关键 marker：

```text
NORTHSTAR_FS_SUBDIR_PATH_COLD_OK task=2 file=SUBDIR/PERSIST.TXT bytes=36 exact=1 missing_dir=-2 persisted=1
```

同一双启动还保留并通过第三十三片目录 marker：

```text
NORTHSTAR_FS_MKDIR_OK task=2 dir=SUBDIR attr=0x10 dot=1 dotdot=1 parent=0 persisted=1 duplicate=-17
NORTHSTAR_FS_MKDIR_COLD_OK task=2 dir=SUBDIR attr=0x10 dot=1 dotdot=1 persisted=1 duplicate=-17
```

最终输出为：

```text
QEMU FAT16 CPL3 create/write/flush and exact cold-reboot readback passed
```

## 回归结果

```text
bash kernel/northstar-kernel-x86_64/tests/run-fat16-tests.sh
36 passed; 0 failed

RUSTFLAGS='-Dwarnings' cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml --target x86_64-unknown-none
PASS

bash -n kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
PASS
bash -n kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
PASS
git diff --check
PASS

NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

root-shell 负向测试同步更新为当前明确语义：`BAD/NAME.TXT` 是语法合法的一层路径，但父目录不存在；内核记录 `NORTHSTAR_FS_CREATE_ERROR reason=FileNotFound`，shell 输出 `error: could not create FAT16 file`。未恢复旧的 root-only `InvalidPath` 语义。

## 非本片范围

本片只支持根目录下一层子目录路径，不实现多级目录、目录删除、目录重命名或通用目录枚举 syscall 扩展。
