# KERNEL-INTEGRATION-ARM64-14：第十批 x86 unsafe 迁入 HAL（帧清零与零值校验）

## 范围与起始盘点

第十四片基于提交 `ea8c078922017ba01491b4a9d42fcc84d2dd96f9`，分支为
`native/kernel-x86_64-v0`。开始前确认工作树干净，并创建了
`.slice-arm64-14-working-tree-backup-20270102-172640/` 工作树备份。本片不修改
`main` 分支，整分支合并继续 HOLD。

对 main 剩余 unsafe 按职责盘点：

| 候选类别 | 盘点结论 | 本片处理 |
|---|---|---|
| 帧所有权 | 分配、释放、失败回滚策略仍属于 main；其中物理帧清零和整页零值检查是独立硬件原语 | 选择清零/校验原语并迁移 |
| 任务表 | 包含调度、地址空间、FPU、文件表和资源回收策略 | 不迁移 |
| 能力/证据状态 | 属于内核策略和证据状态，不是硬件状态 | 不迁移 |

选择帧所有权中的清零/校验原语，是因为它们是明确的固定 frame-pool 硬件内存
操作，可以在 HAL 固定边界内提供整数句柄接口；帧分配、释放、所有权列表和失败
回滚仍保留在 main，避免把策略错误地下沉到 HAL。

## 迁移实现与安全边界

`northstar_arch::x86_64` 新增：

- `zero_frame(frame: u64) -> bool`：只接受页对齐且位于
  `0x0010_0000 .. 0x4000_0000`（上界不包含）的 frame；通过后只写恰好 4096 字节。
- `frame_is_zero(frame: u64) -> bool`：使用同一固定 frame-pool 校验；非法整数
  句柄直接返回 `false`，不读取、不写入。
- 两个接口只接受整数，不暴露 raw pointer、任意物理地址或分配/释放能力；所有
  unsafe 块均有 SAFETY 注释，明确页对齐、范围和单页长度不变量。

main 删除了物理地址到 `&mut [u8; PAGE_SIZE]` 的 raw-pointer 清零 helper，以及
物理帧 `from_raw_parts` 零值 helper。分配、连续分配、释放、demand/brk 回收和
owned-frame 检查改走 HAL。释放路径仍先清零，再转换为 allocator index 并释放；
地址转换失败或 release 失败仍报告失败，不改变原有失败回滚语义。保留的
`frame_allocator::zero_frame(&mut [u8; PAGE_SIZE])` 仅供宿主切片测试使用，不接收
物理地址，也不参与内核物理帧操作。

HAL x86 专属负向测试覆盖：零地址、frame-pool 下界外、frame-pool 上界，以及
非法 zero/read handle；非法输入均在任何内存访问前返回 `false`。

本片真实失败 checkpoint：首次删除旧 helper 后，完整 native acceptance 为
`33 passed, 1 failed`，失败不是 QEMU 内核行为，而是宿主
`run-frame-allocator-tests` 仍导入其安全切片测试 API `frame_allocator::zero_frame`，
编译报 `unresolved import frame_allocator::zero_frame`。恢复该纯切片兼容 API 后，
帧分配器宿主测试 `22 passed, 0 failed`，完整 native acceptance 恢复全绿；未提交
失败代码。

## unsafe 绝对数与分布

统计口径：只计 Git 跟踪的 `kernel/**/*.rs`，unsafe 构造按语言构造计数，排除
`#[unsafe(...)]` 属性，不计 target、Cargo.lock 和备份目录。与第十三片报告相同
的起始数字如下：

| 范围 | 起始非空行 | 起始含 unsafe 关键词行 | 起始 unsafe 构造 | 最终非空行 | 最终含 unsafe 关键词行 | 最终 unsafe 构造 |
|---|---:|---:|---:|---:|---:|---:|
| 全仓 | 23,715 | 490 | 462 | 23,737 | 465 | 455 |
| main.rs | 7,441 | 429 | 411 | 7,434 | 402 | 402 |
| northstar-arch | 895 | 31 | 30 | 923 | 33 | 32 |
| HAL 外 | 22,820 | 459 | 432 | 22,814 | 432 | 423 |

本片结果：全仓构造下降 7，HAL 外构造下降 9，main 构造下降 9；HAL 增加两个
受限帧原语 unsafe 构造，但总量和 HAL 外均下降。全仓构造占比为
`455 / 23,737 = 1.92%`，HAL 外构造占比为 `423 / 23,737 = 1.78%`。服务 crate
`forbid(unsafe_code)` 未回退；历史 clippy lint 本片未扩大修复范围。

## 验收证据

- `cargo test --manifest-path kernel/northstar-arch/Cargo.toml`：`4 passed,
  0 failed`；doc tests `0 passed`。
- `cargo test --manifest-path kernel/northstar-kernel-core/Cargo.toml`：`54 passed,
  0 failed`；doc tests `0 passed`。
- `cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml
  --target x86_64-unknown-none`：通过；仅普通配置未使用导入警告已通过 cfg 收敛。
- `bash kernel/northstar-arm64-boot/run-qemu.sh`：release build 通过；输出
  `Northstar ARM64 boot OK`、能力最小闭环、evidence gate、GICv2 timer+uart、
  `ARM64 TIMER tick=1..98` 和 `ARM64 UART RX byte=69`；`QEMU_EXIT=124` 是既有
  QEMU 常驻循环的 timeout 收尾，不是 marker 失败。
- `bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh`：最终
  `34 passed, 0 failed`，包括 10 个 host suites + core、23 个 QEMU scenarios。
  其中帧分配器宿主测试为 `22 passed, 0 failed`。
- `bash tools/check-unsafe-security-boundary.sh`：
  `UNSAFE_SECURITY_BOUNDARY_OK non_hal_security_surface=0`。
- `git diff --check`：通过。

本片不修改 `main` 分支，整分支合并继续 HOLD。
