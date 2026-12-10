# 确定性沙箱内核：内存管理与分页阶段设计

## 阶段结论

下一阶段先修正 Multiboot2 启动状态，再实现物理页分配器和四级页表。当前 `kernel/boot.S` 直接使用 x86_64 指令，而 Multiboot2 启动协议把控制权交给 32 位保护模式环境。因此，当前 ELF 静态检查通过不代表它已经能被 Multiboot2 真实启动。分页阶段必须把这段过渡补齐，并把每一个内存范围的来源、用途和失败原因写入可验证的内核证据。

这一阶段的产物是一个能在已启用分页的 x86_64 内核环境中稳定建立初始地址空间的 kernel slice。它还不是进程隔离或完整沙箱。用户模式、系统调用、调度器和可信宿主 enforcement 仍然属于后续阶段。

## 当前基线和约束

现有内核包含 Multiboot2 header、链接脚本、独立启动栈、C 入口、VGA/COM1 输出和显式 `hlt` 路径。构建使用 `x86_64-linux-gnu-*` 工具链，不依赖 libc，也不依赖托管运行时。仓库没有 GRUB 或 QEMU，因此静态 ELF 检查必须先于真实启动 smoke test。

本阶段沿用以下约束：

- 内核代码使用 freestanding C 和汇编，不调用 libc。
- 所有地址计算先做溢出检查，再转换为页号或页表索引。
- 内存图中未明确标记为可用的范围一律保留。
- 页表建立、页分配和地址转换遇到不一致时直接 panic 并停机。
- 内核不能把“策略检查通过”描述成硬件隔离已经生效。
- 物理内存分配器必须可重复。相同内存图和相同调用序列产生相同分配结果。

## 分阶段路线

### Phase 0：Multiboot2 到 long mode 的启动转换

Phase 0 是分页代码的前置条件。入口放在单独的 `kernel/arch/x86_64/boot32.S`，当前的 64 位入口拆成 `boot64.S`。启动流程固定为：

1. 在 32 位保护模式入口保存 Multiboot2 magic 和 boot-info 指针。
2. 检查 magic。检查 boot-info 地址是否在可寻址范围内，并保留原始指针。
3. 建立临时 GDT，至少包含 32 位代码段、64 位代码段和数据段。
4. 从静态启动区域分配临时页表。临时页表只允许映射启动代码、内核镜像、启动栈和必要的 VGA 区域。
5. 写入 CR3，开启 CR4.PAE，设置 EFER.LME，再设置 CR0.PG。
6. 通过远跳转进入 64 位代码段。64 位入口重新装载数据段，建立符合 SysV ABI 的栈，再调用 `kernel_main`。
7. 启动转换完成后，交给内核内存初始化器重建正式页表。临时页表不得继续作为长期状态。

临时映射使用 4 KiB 页表，不使用 1 GiB huge page。这样可以让页表检查器验证每一项映射，也避免把 CPU 支持情况隐藏在启动路径中。Phase 0 的完成标准是：静态检查能确认 CR3、CR4、EFER、CR0 和 far jump 的顺序；在具备 GRUB/QEMU 的环境中，串口能打印 `entered-long-mode` 和 boot-info 地址。

### Phase 1：Multiboot 内存图解析

新建 `kernel/memory/boot_memory_map.c` 和 `kernel/include/memory_map.h`。解析 Multiboot2 tag 链时只接受完整、对齐、长度合法的 tag。必须识别 `MULTIBOOT_TAG_TYPE_MMAP`，并拒绝：

- tag 长度小于固定头部或超出 boot-info 总长度；
- entry size 小于规范要求，或不是合理的对齐值；
- `addr + len` 溢出；
- 内存图相互矛盾且无法按保留优先级归一化；
- boot-info、内核镜像、启动栈或页表区域无法从可用内存中完整保留。

内存图归一化规则固定为“保留覆盖可用”。最终输出按物理地址排序，并合并相邻且状态相同的区间。每个区间包含 `base`、`length`、`kind` 和 `source_tag`。`source_tag` 用于串口日志和测试证据，不参与分配决策。

必须保留的范围包括低地址保护区、内核 ELF 的物理加载范围、Multiboot2 信息结构、启动栈、临时页表、正式页表、VGA 显存和内核自身的静态数据。内核加载范围从链接符号导出，不由硬编码地址替代。

### Phase 2：确定性物理页分配器

第一版使用 4 KiB frame bitmap，不使用 buddy allocator。bitmap 的每一位表示一个物理页。状态只有两种对外可见结果：`free` 和 `reserved/allocated`。内部可以记录保留原因，以便诊断。

分配器初始化步骤固定为：

1. 根据归一化内存图把所有 frame 标记为 reserved。
2. 只把 `available` 区间内、未与任何保留范围重叠的完整页标记为 free。
3. 从最低合法页号开始线性扫描。
4. 分配时返回最低可用 frame，并立即标记为 allocated。
5. 释放时只允许释放由分配器标记为 allocated 的 frame。释放保留页、重复释放或未对齐地址都必须 panic。

第一版不支持物理内存热插拔、NUMA、DMA zone 或大页。分配器提供以下接口：

```c
struct frame_allocator;

bool frame_allocator_init(struct frame_allocator *, const struct memory_map *,
                          uintptr_t bitmap_storage, size_t bitmap_bytes);
bool frame_alloc(struct frame_allocator *, uintptr_t *physical_address);
bool frame_free(struct frame_allocator *, uintptr_t physical_address);
size_t frame_free_count(const struct frame_allocator *);
```

接口返回 `bool` 只表示正常的资源不足。参数非法、状态破坏和保留区冲突必须进入 `kernel_panic`, 不得伪装成普通耗尽。

分配出去的页在调试构建中填充固定字节模式。释放页填充另一种固定模式。这样可以发现越界访问、重复释放和未初始化读取。填充操作不改变分配顺序，也不依赖时间。

### Phase 3：正式四级页表

第一版使用 x86_64 四级页表和 4 KiB 页。页表项只允许使用已经明确实现的位：Present、Writable、User、Write-through、Cache-disable、Accessed、Dirty、NX。没有实现的保留位必须保持为零。

初始地址空间采用低地址内核布局：

- `[0, 2 MiB)`：仅映射实际需要的启动和早期硬件区域，未使用页不建立映射；
- 内核代码：Present、Supervisor、Read-only、Executable；
- 内核只读数据：Present、Supervisor、Read-only、NX；
- 内核可写数据和 BSS：Present、Supervisor、Writable、NX；
- 内核栈：Present、Supervisor、Writable、NX；
- VGA 显存：Present、Supervisor、Writable、NX、Cache-disable；
- 未映射区域：保持 not-present，访问时进入 page fault。

本阶段不做 higher-half kernel。higher-half 会在物理分配器和异常处理稳定后单独设计，避免把启动转换、地址重定位和分页错误混在一个增量中。

页表 API 先限制为以下操作：

```c
bool paging_init(const struct memory_map *, struct frame_allocator *);
bool paging_map_kernel(uintptr_t virtual_address, uintptr_t physical_address,
                       enum page_permissions);
bool paging_unmap(uintptr_t virtual_address);
bool paging_translate(uintptr_t virtual_address, uintptr_t *physical_address);
uintptr_t paging_root_physical_address(void);
```

`paging_map_kernel` 必须拒绝未对齐地址、覆盖已有映射、用户权限、可写可执行组合和未保留的物理页。`paging_unmap` 先验证映射属于内核拥有的页表，再清除项并执行 `invlpg`。页表页的生命周期由分配器记录，不能把普通数据页误当成页表页释放。

## 确定性和 failure-closed 规则

分页初始化的输入是 Multiboot2 内存图、内核链接符号和固定启动配置。输出是正式 CR3、页表摘要、已保留物理范围和自由 frame 数量。摘要使用规范化的 NDJSON 表示，并对每个页表页记录物理地址、父表索引和非零项摘要。

以下情况都必须产生结构化 panic 原因并停机：

- Multiboot2 magic 或 boot-info 结构无效；
- 内存图解析出现长度、对齐或算术溢出；
- 内核、boot-info、栈或页表区域无法保留；
- 物理页分配器返回了保留页或重复页；
- 页表项出现非法权限组合；
- 页表 root、子表或映射地址不满足 4 KiB 对齐；
- 正式 CR3 与构建摘要不一致；
- 需要的 CPU paging feature 不存在。

panic 路径只写入固定格式的串口错误、VGA 错误状态和 panic code，然后关闭中断并进入 `cli; hlt` 循环。它不能继续运行，也不能回退到无分页地址空间。

## 测试和证据

测试分为宿主纯函数测试、ELF 静态测试和真实启动测试。宿主测试不执行特权指令，使用伪造的内存图和内存缓冲区验证：

- 可用区间与保留区间的交叠归一化；
- 地址加法溢出和非对齐输入；
- 最低 frame 优先分配、释放、重复释放和耗尽；
- 页表索引计算、映射覆盖拒绝、权限组合拒绝；
- 相同输入产生相同 bitmap、CR3 布局和摘要。

ELF 测试继续检查 Multiboot2 header 位于文件前 32 KiB，并增加以下检查：

- 32 位启动入口和 64 位入口都存在；
- `.boot32`、`.boot64`、`.text`、`.rodata`、`.data`、`.bss` 和页表启动区段存在；
- 代码段没有 Writable，数据段没有 Executable；
- 内核链接符号覆盖范围不与 boot-info 保留策略冲突；
- 生成的页表摘要格式稳定。

具备 QEMU/GRUB 的 runner 出现后，再加入真实启动 smoke：串口输出必须按 `multiboot2 -> paging-disabled -> long-mode -> memory-map -> paging-ready -> halt` 顺序出现。没有串口完整序列时，测试失败。当前 sandbox 没有这些工具，因此不能提前宣称该项通过。

## 文件和提交拆分

建议拆成四个小提交，每个提交都能独立构建：

1. `boot32.S`、`boot64.S` 和 linker section：完成 32 位到 long mode 的转换。
2. `memory_map.*`：解析、归一化和保留范围计算。
3. `frame_allocator.*`：bitmap 分配器、调试填充和单元测试。
4. `paging.*`：四级页表、权限检查、摘要和静态门禁。

每个提交都运行 `make kernel-check`、相关宿主测试和 `git diff --check`。任何提交都不把 Python Agent runtime、host adapter 或 egress sidecar 重新命名为硬件内核。