# KERNEL-INTEGRATION-35：FAT16 多层子目录路径解析

## 范围

第三十五片将第三十四片的一层 `SUBDIR/FILE.TXT` 扩展为多段路径，真实验收覆盖 `SUBDIR/SUB2/FILE.TXT`。不改变 syscall ABI，不修改 `main.rs`，不实现目录删除、目录重命名或通用目录枚举扩展。

路径解析采用无堆分配的固定组件数组，最多容纳 16 个合法 8.3 组件；用户态路径缓冲仍为 32 字节，因此该上限覆盖当前 ABI 可传入的路径长度。解析不再硬编码“父目录 + 叶子”两段，而是逐段沿目录 cluster 链从根目录向下解析。

## 核心实现

- 新增 `PathParts`，将路径分割为多个 `[u8; 11]` FAT16 8.3 组件。
- 空段、空路径、非法 8.3 组件和超过固定组件上限的路径返回 `InvalidPath`。
- 新增 `resolve_parent_directory_io`，从根目录开始逐层调用现有目录 cluster 链扫描 helper，得到叶子父目录 cluster。
- `find_directory_cluster_io` 统一支持根目录和任意已解析子目录中的目录项查找，并验证目标确实是目录。
- `open_file_io`、`create_file_io`、`rename_file_io`、`delete_file_io` 全部改用多段父目录解析。
- `create_directory_io` 接入多段父目录解析，因此支持 `mkdir SUBDIR/SUB2`；新目录的 `..` 目录项指向实际父目录 cluster，根目录父级仍使用 0。
- 子目录文件继续使用真实目录项 LBA/offset，读写、长度更新、重命名和删除复用既有路径。
- 路径遍历和目录链校验保持 `#[inline(never)]` helper 拆分，控制 CPL0 栈深度。

## 宿主回归

新增 `supports_two_level_subdirectory_file_lifecycle`，覆盖：

1. 创建 `SUBDIR`；
2. 创建 `SUBDIR/SUB2`；
3. 同名二级目录创建返回 `FileExists`；
4. 缺失父目录 `MISSING/SUB2/FILE.TXT` 返回 `FileNotFound`；
5. 创建 `SUBDIR/SUB2/FILE.TXT`；
6. 写入并读回精确内容；
7. 重命名为 `SUBDIR/SUB2/RENAMED.TXT`；
8. 验证旧路径不存在；
9. 删除并验证新路径不存在。

同时将原多级非法路径负向用例改为真正非法的空段路径 `INIT//ELF/TOO.TXT`，因为本片之后多级路径本身不再是语法错误。

结果：

```text
bash kernel/northstar-kernel-x86_64/tests/run-fat16-tests.sh
37 passed; 0 failed
```

## QEMU 双启动验收

真实 CPL3 首启流程在既有 FAT16 用户 ABI 流程中加入：

- `mkdir SUBDIR/SUB2`，重复创建返回 `-17`；
- 创建、写入、关闭并重新打开 `SUBDIR/SUB2/FILE.TXT`；
- 读回并逐字节校验；
- 重命名、旧路径不存在校验、删除和删除后不存在校验；
- 创建并写入 `SUBDIR/SUB2/PERSIST.TXT`；
- `MISSING/SUB2/FILE.TXT` 返回 `-2`。

冷启动流程重新打开同一持久化镜像，读取 `SUBDIR/SUB2/PERSIST.TXT` 并逐字节校验，同时再次验证缺失父目录错误。

由于本片约束不修改 `main.rs`，复用现有 81/82 syscall marker 作为真实流程成功闸门；两层目录的所有操作均发生在 marker 之前，任一步失败都不会输出 marker。专用 QEMU 双启动最终通过：

```text
bash kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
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

## 非本片范围

本片不改变 syscall ABI，不修改 `main.rs`，不支持 `.`/`..` 作为用户路径导航，不实现目录删除、目录重命名、目录移动或目录枚举 syscall。
