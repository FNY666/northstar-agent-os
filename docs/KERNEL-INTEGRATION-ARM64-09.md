# KERNEL-INTEGRATION-ARM64-09：第五批 x86 unsafe 迁入 HAL（固定 IDT/TSS 任务状态）

## 范围与起始盘点

第九片起始提交：`3a41e0606a2c2cd439829f5c758328b087768d00`，分支为
`native/kernel-x86_64-v0`。开始前确认本地/远端同步为 `0/0`、工作树干净，并创建了时间戳工作树备份；验收后删除备份和生成物。

统计只包含 Git 跟踪的 `kernel/**/*.rs`，排除 target、Cargo.lock 和备份目录。第八片结束基线：全仓 23,500 个非空 Rust 行、505 个含 `unsafe` 的关键词行、477 个 unsafe 构造；HAL 外 453 个构造，`main.rs` 432 个构造。

### 四类候选盘点

| 候选类别 | 盘点结论 | 本片处理 |
|---|---|---|
| 页表 | 地址空间构造、PTE 写入、CR3、用户窗口和权限不变量混合，不能把 raw pointer 交给 HAL | 不迁移 |
| 物理帧 | 与 E820、分配/回收、清零和所有权混合，任意物理地址接口会扩大权限 | 不迁移 |
| 任务表 | 任务表本身含调度、地址空间、FPU、文件表和资源回收状态；但固定 IDT/TSS 是独立的架构任务状态 | 选择固定 IDT/TSS 子类 |
| 能力/证据状态 | 属于内核策略和测试观测状态，不是硬件状态，不能由 HAL 持有 | 不迁移 |

选择固定 IDT/TSS 子类的理由：它只涉及固定 256 项 IDT、固定 104 字节 long-mode TSS、固定 GDT TSS descriptor 槽位和链接器提供的 256 项 ISR 表；接口只接受经过验证的内核栈顶，不接受指针、物理地址或任务句柄。

## 迁移实现与安全边界

`northstar-arch::x86_64` 新增固定契约：

- `tss_stack_top_valid(stack_top)`：拒绝零值和非 16 字节对齐栈顶；
- `install_tss_and_idt(stack_top)`：只操作 HAL 自有的固定 IDT/TSS 存储、固定 GDT 槽位和固定 ISR 表；
- `set_tss_rsp0(stack_top)`：只更新 HAL 固定 TSS 的 RSP0 字段；
- TSS 字节状态采用固定长度 `[AtomicU8; 104]`，RSP0 与 I/O bitmap 偏移通过安全原子写入，避免额外的 mutable-static unsafe 构造。

IDT 装载保留一个 HAL unsafe 块，并补充 `SAFETY` 注释：外部符号是固定链接器 ISR 表/GDT 槽位，调用方不能提供地址；IDT/TSS 存储由 HAL 自有且长度固定。`main.rs` 删除 `IdtEntry`、`IdtRegister`、TSS/IDT 静态存储、外部 ISR/GDT 声明及原始装载 unsafe；调度点通过无 unsafe 的 wrapper 更新 RSP0。

负向测试 `tss_stack_top_boundary_rejects_zero_and_unaligned_values` 验证 `0` 和 `0x8001` 被拒绝，合法 `0x8000` 被接受。该验证在任何指针构造或硬件装载前执行。

## unsafe 绝对数与分布

最终 Git 跟踪 Rust 统计：

| 范围 | 非空行 | 含 unsafe 关键词行 | unsafe 构造 |
|---|---:|---:|---:|
| 全仓 | 23,526 | 505 | 476 |
| `northstar-kernel-x86_64` | 16,481 | 464 | 445 |
| `main.rs` | 7,571 | 448 | 430 |
| `northstar-arch` | 576 | 25 | 25 |
| `northstar-kernel-core` | 6,388 | 11 | 5 |
| `northstar-arm64-boot` | 81 | 3 | 0 |
| HAL 外 | 22,950 | 480 | 451 |

相对于第八片基线：

```text
全仓构造：477 -> 476，下降 1
HAL 外构造：453 -> 451，下降 2
main.rs：432 -> 430，下降 2
northstar-arch：24 -> 25，增加 1（固定 IDT 装载 unsafe 块）
```

本片将两个 main unsafe 构造收敛为一个带完整安全不变量的 HAL unsafe 构造，并移除一个不必要的 unsafe 外部符号声明，因此全仓净下降 1，HAL 外净下降 2。全仓构造占比为 `476 / 23,526 = 2.02%`，HAL 外构造占比为 `451 / 23,526 = 1.92%`。能力/证据状态、任务表、页表和物理帧的整体迁移未在本片宣称完成。服务 crate 的 `forbid(unsafe_code)` 未回退；历史 clippy lint 未扩大修复范围。

## 验收证据

- `cargo test --manifest-path kernel/northstar-arch/Cargo.toml`：`4 passed, 0 failed`；doc tests `0 passed`。
- `cargo test --manifest-path kernel/northstar-kernel-core/Cargo.toml`：`54 passed, 0 failed`；doc tests `0 passed`。
- `cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml --target x86_64-unknown-none`：通过。
- `bash kernel/northstar-arm64-boot/run-qemu.sh`：release build 成功；ARM64 capability/evidence、GIC、timer、UART marker 全部出现，UART RX `byte=69`；`QEMU_EXIT=124` 为既有脚本 timeout 收尾。
- `bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh`：`34 passed, 0 failed`，包括 `10` 个 host suites + core、`23` 个 QEMU scenarios。
- `bash tools/check-unsafe-security-boundary.sh`：`UNSAFE_SECURITY_BOUNDARY_OK non_hal_security_surface=0`。
- `git diff --check`：通过。

本片不修改 `main` 分支，整分支合并继续 HOLD。
