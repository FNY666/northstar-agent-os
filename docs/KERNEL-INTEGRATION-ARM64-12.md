# KERNEL-INTEGRATION-ARM64-12：第八批 x86 unsafe 迁入 HAL（固定四级地址空间构造）

## 范围与起始盘点

第十二片基于提交 `6ce0d737fdbc6b0b7c7ea4a9b04ae1786a7c361f`，分支为
`native/kernel-x86_64-v0`。开始前确认工作树干净，并创建了
`.slice-arm64-12-working-tree-backup-20270102-162605/` 工作树备份。本片不修改
`main` 分支，整分支合并继续 HOLD。

对 `main.rs` 剩余 unsafe 按职责盘点：

| 候选类别 | 盘点结论 | 本片处理 |
|---|---|---|
| 页表构造 | 固定的 PML4/PDPT/PD/PT 四级用户地址空间初始化，可把策略固定在 HAL 接口内 | 选择并迁移 |
| PTE 写入 | 映射权限和物理页生命周期仍由 main 决定；通用写接口会扩大 HAL 权限 | 不迁移 |
| 帧所有权 | 与 E820、分配、回收和零化生命周期绑定 | 不迁移 |
| 任务表 | 含调度、地址空间、FPU、文件表和资源回收策略 | 不迁移 |
| 能力/证据状态 | 属于内核策略和证据状态，不是硬件状态 | 不迁移 |

选择页表构造的理由是：它是一个完整、固定布局且可证明边界的硬件操作子类；
相较于通用 PTE 写入或帧所有权迁移，不会把任意物理内存访问或生命周期策略
暴露给 HAL 调用方。

## 迁移实现与安全边界

`northstar_arch::x86_64` 新增：

- `address_space_frame_inputs_valid(pml4, pdpt, pd, pt)`：只接受页对齐、位于固定
  `0x0010_0000 .. 0x4000_0000` frame pool 的四个 frame 地址，并拒绝零地址、越界、
  未对齐和重复 frame；
- `build_user_address_space(pml4, pdpt, pd, pt)`：先完成上述校验，失败立即返回
  `false`，不进行任何写入；成功后只初始化固定的四级用户地址空间结构；
- `__pd` 仅由 HAL 绑定 linker 所有的固定内核 identity-map 来源；调用方不能传入
  source pointer；
- 接口只接受整数 frame 地址，不接受 raw pointer，不提供任意物理内存读写、任意
  PTE 读写、分配或释放接口；
- main 的四个地址空间初始化调用点（FAT16 子进程、task A、task B、普通子进程）
  均改走该接口，非法结果 fail-closed 并回滚已分配 frame；
- HAL 内唯一写入 unsafe 块的 SAFETY 注释明确了四个目标 frame 的对齐、唯一性、
  frame-pool 范围和固定 linker source 不变量。

新增负向测试覆盖：未对齐 frame、重复 frame、frame-pool 上界越界；同时保留已有
用户页表 root 的零地址、未对齐和越界测试。当前执行主机为 AArch64，因此 HAL host
test binary 不列出 `target_arch = x86_64` 专属测试；x86 freestanding 编译和 native
QEMU 均验证了 x86 编译/运行路径。尝试使用 x86_64 host test target 时，链接器在
AArch64 主机报 `cc: error: unrecognized command-line option '-m64'`，属于主机工具链
限制，不是代码测试失败。

## unsafe 绝对数与分布

统计口径与第十一片一致：只计 Git 跟踪的 `kernel/**/*.rs`，`unsafe` 构造按
`unsafe` 语言构造计数，不把 `#[unsafe(...)]` 属性计作构造；排除 target、Cargo.lock
和备份目录。

| 范围 | 起始非空行 | 起始含 unsafe 关键词行 | 起始 unsafe 构造 | 最终非空行 | 最终含 unsafe 关键词行 | 最终 unsafe 构造 |
|---|---:|---:|---:|---:|---:|---:|
| 全仓 | 23,603 | 500 | 472 | 23,673 | 498 | 470 |
| `main.rs` | 7,482 | 441 | 423 | 7,479 | 438 | 420 |
| `northstar-arch` | 742 | 29 | 28 | 815 | 30 | 29 |
| HAL 外 | 22,861 | 471 | 444 | 22,858 | 468 | 441 |
| `northstar-kernel-core` | 6,388 | 11 | 5 | 6,388 | 10 | 5 |
| `northstar-arm64-boot` | 81 | 3 | 0 | 81 | 3 | 0 |

本片结果：全仓构造 `472 -> 470`，下降 2；HAL 外构造 `444 -> 441`，下降 3；
main 构造 `423 -> 420`，下降 3；HAL 增加 1 个受限地址空间初始化 unsafe 构造。
全仓构造占比为 `470 / 23,673 = 1.98%`，HAL 外构造占比为
`441 / 23,673 = 1.86%`。服务 crate 的 `forbid(unsafe_code)` 未回退；历史 clippy
lint 本片未扩大修复范围。

## 验收证据

- `cargo test --manifest-path kernel/northstar-arch/Cargo.toml`：`4 passed, 0 failed`；
  doc tests `0 passed`。AArch64 host 不编译 x86 专属测试。
- `cargo test --manifest-path kernel/northstar-kernel-core/Cargo.toml`：`54 passed,
  0 failed`；doc tests `0 passed`。
- `cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml
  --target x86_64-unknown-none`：通过。
- `bash kernel/northstar-arm64-boot/run-qemu.sh`：release build 和 QEMU marker 全部
  通过；包含 capability/evidence、GIC、timer、UART RX `byte=69`。`QEMU_EXIT=124`
  为既有 timeout 收尾语义。
- `bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh`：`34 passed,
  0 failed`，包括 `10` 个 host suites + core、`23` 个 QEMU scenarios。
- `bash tools/check-unsafe-security-boundary.sh`：
  `UNSAFE_SECURITY_BOUNDARY_OK non_hal_security_surface=0`。
- `git diff --check`：通过。

本片不修改 `main` 分支，整分支合并继续 HOLD。
