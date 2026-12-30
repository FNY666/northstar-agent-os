# KERNEL-INTEGRATION-36：FAT16 空目录删除与目录链回收

## 范围与语义

第三十六片实现 FAT16 目录删除能力，采用“只允许删除空目录，非空目录明确拒绝”的语义，不做静默递归删除。删除目标目录时只允许存在 `.`、`..`、已删除项、LFN 项和 volume-label 项；任何其他有效目录项都会返回 `Error::IsDirectory`，经现有 ABI 映射为 `-21`。因此非空目录及其内容都保持不变。

本片不新增 syscall，不修改 `main.rs`：目录删除复用 syscall 37 delete ABI，由内核根据目录项属性区分普通文件和目录；目录创建继续使用 syscall 38。root shell 新增 `mkdir DIR`（用于真实构造 shell 场景）和 `rmdir DIR` 命令。

## 核心实现

- 新增 `find_directory_entry_io`，统一返回目录项起始 cluster、大小、所在 LBA/offset 和 attributes；普通文件查找复用该 helper。
- `delete_file_io` 识别目录属性，拒绝将目录走普通文件删除路径。
- 新增 `delete_empty_directory_io`：
  - 完整扫描根目录或任意深度子目录的 cluster 链；
  - 跳过 `0xE5`、LFN `0x0F`、volume label `0x08`，允许 `.` 和 `..`；
  - 发现其他有效项返回 `IsDirectory`，不改变 FAT 或父目录项；
  - 空目录删除时释放整条目录 cluster 链，并将父目录项标记为 `0xE5`；
  - FAT 提交或目录项写入失败时恢复原 FAT 链，保持失败零副作用。
- root shell 的 `rmdir` 调用 syscall 37：成功输出 `directory removed`，非空目录输出 `error: directory not empty; it was not changed`，缺失路径复用 `error: file not found`。
- 所有目录链校验与释放路径继续使用独立 `#[inline(never)]` helper 控制 CPL0 栈深度。

## 宿主回归

新增 `removes_only_empty_directories_and_reclaims_nested_clusters`，覆盖：

1. 创建两层目录 `SUBDIR/SUB2`；
2. 在二级目录中创建文件；
3. 删除非空二级目录，确认明确拒绝且目录未改变；
4. 删除文件后删除二级空目录，再删除一级空目录；
5. 确认两级目录项与 cluster 链均回收；
6. 同名目录重建并确认复用已释放 cluster；
7. 缺失路径返回 `FileNotFound`。

结果：

```text
bash kernel/northstar-kernel-x86_64/tests/run-fat16-tests.sh
38 passed; 0 failed; 0 ignored
```

## 真实 QEMU 验收

### root shell QMP 双启动

`run-root-shell-qemu.sh` 通过真实 PS/2/QMP 键盘在 CPL3 root shell 执行：

- `mkdir EMPTY` 成功；重复创建返回 `error: directory already exists`；
- `rmdir MISSING` 返回 `error: file not found`；
- `rmdir EMPTY` 成功，随后同名 `mkdir EMPTY` 成功，证明目录项/cluster 可重建；
- 创建 `NONEMPTY/CHILD.TXT` 后执行 `rmdir NONEMPTY`，返回 `error: directory not empty; it was not changed`；
- 冷启动使用同一 FAT16 镜像，`rmdir EMPTY` 再次成功，证明同名重建目录的持久化与删除状态正确。

结果：

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
QEMU QMP PS/2 keyboard: ... passed
QEMU cold reboot with the same IDE FAT16 image: created text remained identical
NORTHSTAR_SERIAL_SHELL=1: serial keyboard input, help/list, FAT16 child execution and prompt return passed
```

### FAT16 CPL3 双启动

既有专用用户 ABI 双启动保持通过。其首启覆盖多级目录路径文件创建/写入/删除、cluster 复用和目录创建，冷启动覆盖同一镜像上的目录路径持久化与删除后复用文件读回；本片新增的目录删除核心由宿主 38 项回归和 root shell 的真实 CPL3 `rmdir` 交互闸门覆盖。

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
QEMU FAT16 CPL3 create/write/flush and exact cold-reboot readback passed
```

## 完整验收

```text
RUSTFLAGS='-Dwarnings' cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml --target x86_64-unknown-none
PASS

git diff --check
PASS

bash -n kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
PASS
bash -n kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
PASS

NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
Native acceptance summary: 34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

native acceptance 中 FAT16 host suite 为 38 passed；root-shell QEMU、FAT16 user ABI QEMU 均为 PASS，完整 23 个 QEMU scenarios 均通过。

## 变更文件

- `kernel/northstar-kernel-x86_64/src/fat16.rs`
- `kernel/northstar-kernel-x86_64/src/user_task_root_shell.S`
- `kernel/northstar-kernel-x86_64/tests/fat16_tests.rs`
- `kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh`
- `docs/KERNEL-INTEGRATION-36.md`

未修改 `kernel/northstar-kernel-x86_64/src/main.rs`，未新增 syscall，未采用递归删除语义。
