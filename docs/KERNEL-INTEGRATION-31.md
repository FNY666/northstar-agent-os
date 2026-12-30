# 第三十一片：FAT16 根目录文件重命名 syscall

## 范围

本片新增 syscall 36：`syscall 36(rdi=old_path, rsi=new_path)`。它只处理 FAT16 固定根目录中的普通 8.3 文件，成功返回 0。

路径由内核读取并校验为 ASCII、长度不超过 11 个非 NUL 字节；`short_name()` 负责 8.3 语法校验、非法字符拒绝和大写规范化。源文件必须存在，目标文件必须不存在；源名与目标名相同以及目标已存在均返回 `FileExists` 对应错误，不覆盖任何目录项。源不存在返回 `FileNotFound`。

## 文件系统不变量

重命名只读取源目录项所在 sector，并替换目录项前 11 个短名字节。属性、起始 cluster、文件长度、目录项其余字段以及 FAT cluster 链保持不变。目录 sector 写入失败时清理 sector cache 并返回错误。当前 task 中已打开的 descriptor 按目录 LBA/offset同步内存短名，因此重命名后已有 descriptor 仍指向同一文件对象。

## 用户态 ABI 验收

用户态 FAT16 ABI 流程通过真实 CPL3 syscall 36 完成以下检查：

- 首次启动执行 `NEW.TXT -> RENAMED.TXT`；
- 新名后续可被打开，长度保持 17 字节；
- 旧名打开返回 `-2`；
- 已存在的 `REUSE.TXT` 作为目标时返回 `-17`，不覆盖目标；
- marker 76 报告 `content=17 old_missing=1 target_exists=1 unchanged=1 persisted=1`；
- 第二次 QEMU 冷启动打开 `RENAMED.TXT`，长度、内容和 FAT16 truncate/reuse 持久化证据均通过；
- harness 保留第三十片 truncate、跨 cluster 释放与复用的全部必选 marker。

冷启动探测使用 `open(RENAMED.TXT)`，避免把“源不存在优先于目标检查”的错误优先级误判成首次启动。

## 链接布局说明

rename 流程增加后，测试用户 ELF 的 `.text` 超过原固定数据页。保留 RX/RW 两个 PT_LOAD，并将测试 `.data` 页移到 `0x40003000`；`0x40002000` 继续作为既有负向用户指针测试地址，避免改变原有非法地址语义。该调整仅影响测试 ELF 链接布局，不改变内核用户 ABI。

## 证据

专用命令：

```text
NORTHSTAR_QEMU_TIMEOUT=90s bash kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
```

首启输出包含：

```text
NORTHSTAR_FS_RENAME_OK task=2 old=NEW.TXT new=RENAMED.TXT content=17 old_missing=1 target_exists=1 unchanged=1 persisted=1
```

冷启动输出包含：

```text
NORTHSTAR_FS_TRUNCATE_COLD_OK task=2 file=RENAMED.TXT size=17 exact=1 released_tail_clusters_persisted=1 reuse_persisted=1
NORTHSTAR_FS_COLD_BOOT_READBACK_OK task=2 file=RENAMED.TXT exact=1
```
