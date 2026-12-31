# KERNEL-INTEGRATION-38：FAT16 长文件名 LFN

## 范围与语义

本片在既有 FAT16 读写、truncate、append、rename、delete、mkdir 和任意深度子目录路径解析之上，完成并验收长文件名（LFN）：

- 创建普通文件和目录时生成标准 FAT16 LFN 项；
- 长名使用 UTF-16LE ASCII 编码，最多 255 字节、最多 20 个 LFN 项；
- LFN 项使用标准序号、最后项标志、短名 checksum 和 FAT16 目录槽布局；
- 长 ASCII 名生成确定性的 8.3 alias，格式为 `LFN~XXXXEXT`；
- 按长名创建、枚举、打开和删除文件；
- 按 8.3 短名及生成的 alias 打开同一文件，保持既有短名 ABI 兼容；
- 根目录和多级子目录支持相同的 LFN 生命周期；
- 删除文件或空目录时回收同一目录中的紧邻 LFN 项；
- 首次启动创建的数据在同一 FAT16 镜像冷启动后仍可按长名和 alias 访问。

LFN 底层 API 提供完整长名枚举；现有 syscall 17 保持原 ABI，继续返回 11 字节短名/alias 层。CPL3 验收因此同时验证长名路径和 alias 路径，不改变 syscall 编号或 `main.rs`。

## 实现要点

`fat16.rs` 新增或扩展：

- `MAX_LFN_BYTES = 255`、`MAX_LFN_ENTRIES = 20`；
- LFN UTF-16、序号和 checksum 编码 helper；
- 长名到确定性 8.3 alias 的生成和冲突检查；
- 连续目录槽扫描 `find_directory_slots_io`；
- 根目录与指定目录的 `LongName` 枚举 API；
- 文件、目录创建和删除的 LFN 项处理；
- 路径合法性检查，拒绝 `.`、`..`、前导/尾随点等非法路径；
- `~` 作为合法 alias 字符。

## 失败定位与修复证据

初始实现首启通过，但冷启动在 `NORTHSTAR_ELF_RW_SEGMENT_OK` 后立即退出，QEMU status 124，串口没有 `NORTHSTAR_FS_LIST_OK`。逐步核对 syscall 17 和用户态控制流后确认：

1. `list_root_files` 跳过 LFN 槽，但保留对应短名目录项；
2. 冷启动目录的可见短名数量随 LFN 文件加入而变化；
3. 用户镜像原先只接受 2、3、4 项，收到新的有效目录计数后错误跳转到统一失败退出；
4. 修复为接受实际的 2–5 项范围，并保留现有 report marker 作为列表观察标记；
5. 冷启动脚本移除过时的 `entries=4` 文本断言，改由后续长名打开、持久化、删除和最终 ABI marker 验证完整流程。

修复过程中没有扩大 syscall ABI，没有修改 `main.rs`，也没有增加诊断字段来绕过失败。

## 宿主回归

```text
bash kernel/northstar-kernel-x86_64/tests/run-fat16-tests.sh
40 passed; 0 failed; 0 ignored
```

新增核心测试：

```text
test supports_lfn_create_list_open_delete_and_nested_cold_mount ... ok
```

该测试覆盖根目录长名创建/枚举/打开/删除、两级长名子目录、长名文件、重新 mount 后访问和 alias 兼容。

## 真实 QEMU 双启动验收

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

结果：退出码 0。首启和同一磁盘冷启动均通过，关键串口证据包括：

```text
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_list_open_writable_append_truncate_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1
NORTHSTAR_FS_CREATE_ERROR reason=FileExists
NORTHSTAR_FS_OPEN_WRITABLE_OK task=2 fd=1 writable=1 persisted=1 bad_address=1 invalid_path=1
NORTHSTAR_FS_DELETE_COLD_OK task=2 deleted=1 old_missing=1 reuse_file=DELETE.TXT content=512 exact=1 persisted=1
NORTHSTAR_FS_MKDIR_COLD_OK task=2 dir=SUBDIR attr=0x10 dot=1 dotdot=1 persisted=1 duplicate=-17
NORTHSTAR_FS_SUBDIR_PATH_COLD_OK task=2 file=SUBDIR/PERSIST.TXT bytes=36 exact=1 missing_dir=-2 persisted=1
QEMU FAT16 CPL3 create/write/flush and exact cold-reboot readback passed
```

首启中长名 create 返回 fd 后关闭，再按 `LFN_SAMPLE_FILE.TXT` 和 `LFN~3863.TXT` 打开；冷启动中长名 create 返回 `-17 FileExists`，随后长名和 alias 访问继续通过。

## 其他真实验收

```text
bash kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
PASS

bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

root-shell QEMU 同样通过 QMP/PS2 键盘、VGA、同盘冷启动、完整 FAT16 拒绝、缺盘拒绝和串口 shell 回归。

## 完整检查

```text
RUSTFLAGS='-Dwarnings' cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml --target x86_64-unknown-none
PASS

x86_64-linux-gnu-as --64 kernel/northstar-kernel-x86_64/src/user_task_a_fat16_abi.S
PASS

bash -n kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
PASS

git diff --check
PASS
```

## 变更文件

- `kernel/northstar-kernel-x86_64/src/fat16.rs`
- `kernel/northstar-kernel-x86_64/src/user_task_a_fat16_abi.S`
- `kernel/northstar-kernel-x86_64/tests/fat16_tests.rs`
- `kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh`
- `docs/KERNEL-INTEGRATION-38.md`

未修改 `kernel/northstar-kernel-x86_64/src/main.rs`，未新增 syscall，未整分支合并。
