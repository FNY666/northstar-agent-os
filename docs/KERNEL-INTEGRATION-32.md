# 第三十二片：FAT16 根目录文件删除 syscall

## 范围

本片新增 syscall 37：`syscall 37(rdi=path)`，删除 FAT16 固定根目录中的普通 8.3 文件，成功返回 0。路径经过内核用户内存边界、ASCII 和 8.3 名称校验；源不存在返回 `FileNotFound` 对应错误。

删除原语先解析并完整验证目录项与 FAT cluster 链，然后将链上每个 FAT 项置零并持久化，最后把目录项首字节改为 `0xE5`。目录项其余字节只读保留，删除不写数据区。FAT 批量写入或目录项写入失败时尝试恢复原 FAT 链，缓存会在失败路径清理。校验和 FAT 批处理位于 `#[inline(never)]` helper，保持 CPL0 栈深度受控。

删除成功后，当前 task 中匹配同一目录 LBA/offset 的已打开 descriptor 被清除，避免已释放 cluster 仍可通过旧 descriptor 写入。

## QEMU 双启动验收

首启流程在真实 CPL3 中完成：

1. 将 `NEW.TXT` 改名为 `RENAMED.TXT`；
2. 删除 `RENAMED.TXT`，再次打开旧名返回 `-2`；
3. 创建 `DELETE.TXT` 并写入 512 个 `0x52` 字节；
4. 内核验证 `RENAMED.TXT` 不存在、`DELETE.TXT` 内容长度为 512，且新文件 cluster 紧接在既有 `REUSE.TXT` cluster 之前，证明删除释放的 cluster 被复用；
5. 第二次 QEMU 冷启动再次确认旧名不存在，`DELETE.TXT` 长度和 512 字节内容完整。

首启 marker：

```text
NORTHSTAR_FS_DELETE_OK task=2 file=RENAMED.TXT deleted=1 old_missing=1 released_clusters=1 reused_cluster=1 content=512 unchanged=1 persisted=1
```

冷启动 marker：

```text
NORTHSTAR_FS_DELETE_COLD_OK task=2 deleted=1 old_missing=1 reuse_file=DELETE.TXT content=512 exact=1 persisted=1
```

冷启动探测使用持久化存在的 `DELETE.TXT`，避免用已删除的旧名进行首次/冷启动区分。
