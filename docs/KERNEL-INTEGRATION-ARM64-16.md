# KERNEL-INTEGRATION-ARM64-16：第十二批 x86 unsafe 迁入 HAL（任务表 FPU 状态）

## 范围与起始盘点

第十六片基于提交 `187ffff899b30a07a296a74adeba55af19c649b1`，分支为
`native/kernel-x86_64-v0`。开始时本地和远端 HEAD 一致、ahead/behind 为 `0/0`，
工作树干净；创建了 `.slice-arm64-16-working-tree-backup-20270103-022704/`
工作树备份。本片不修改 `main` 分支，整分支合并继续 HOLD。

候选类别盘点：

| 候选类别 | 盘点结论 | 本片处理 |
|---|---|---|
| 帧所有权 | 第十四片已迁移物理帧清零/零值校验；分配、释放和回滚仍属于 main | 不重复迁移 |
| 任务表/执行状态 | `USER_FPU_STATES` 是固定 3 槽、每槽 512 字节的 x86 FPU 执行状态表；`boot.S` 在启动、中断和用户态恢复路径直接访问它，并直接访问 `IDLE_FPU_STATE` | 选择并迁移 |
| 能力/证据状态 | 属于 core/main 的策略和证据状态，不是固定架构执行状态 | 不迁移 |

选择 FPU 状态表的理由是：它是架构切换路径必须使用的固定布局状态，适合由 HAL
拥有；main 只需传递有限整数槽索引，不需要暴露 raw pointer、任意物理地址或任意
内存读写。该对象是真实硬件执行状态，不是额外诊断字段或测试 harness。

## 迁移实现与安全边界

`northstar_arch::x86_64` 新增固定布局存储与受限接口：

- `FpuStateStorage`：固定为 3 个槽、每槽 512 字节，16 字节对齐。
- `IdleFpuStateStorage`：固定为 512 字节、16 字节对齐。
- `clear_fpu_state(slot: usize) -> bool`：只接受 `0..3` 内槽索引，非法索引返回
  `false` 且不写入。
- `copy_fpu_state(source: usize, destination: usize) -> bool`：源和目标都必须是
  合法槽；同槽复制是安全 no-op，非法输入返回 `false` 且不写入。

HAL 内部把清零和复制收束到一个更新块：边界校验在进入前完成，写入范围恒为单个
512 字节槽，复制仅在不同槽之间进行。保留的 unsafe 均有 SAFETY 注释，说明槽边界、
固定表大小和不重叠不变量。

为保持既有汇编 ABI，HAL 继续导出 `USER_FPU_STATES` 和 `IDLE_FPU_STATE` 同名符号。
因此 `boot.S` 的 `fxsave64`/`fxrstor64` 地址计算和布局未改变；main 删除原来的
`FpuState`、`USER_FPU_STATES`、`IDLE_FPU_STATE` 声明，并将子任务创建、复用和回收
路径的 raw-pointer 初始化/复制/清零改为整数槽 HAL 调用。回收路径把清零返回值并入
资源释放成功条件，失败不会伪报成功。

HAL 负向测试覆盖越界清零、源越界复制、目标越界复制；这些调用均返回 `false`。
`northstar-arch` host 默认运行在 AArch64，x86 专属测试由 x86 freestanding/native
路径覆盖。

## 失败 checkpoint

首次 freestanding 检查发现 `IDLE_FPU_STATE` 错误复用了 1536 字节任务表类型，编译
报数组长度应为 1536、实际为 512。该失败发生在提交前，未产生 ABI 链接失败或提交；
随后增加独立 512 字节 idle 类型并重跑通过。另一次统计发现全仓 unsafe 构造暂时持平
为 450；将两个 HAL 操作合并到一个受限更新块后，全仓严格下降至 449。两项问题均已
修复并通过最终验收。

## unsafe 绝对数与分布

统计口径：只计 Git 跟踪的 Rust 文件；非空行按去除空白后计数，unsafe 关键词行按行
计数，unsafe 构造按 `unsafe {`/`unsafe fn`/`unsafe impl` 计数并排除
`#[unsafe(...)]` 属性。

| 范围 | 第十五片最终非空行 | 第十五片 unsafe 关键词行 | 第十五片 unsafe 构造 | 第十六片最终非空行 | 第十六片 unsafe 关键词行 | 第十六片 unsafe 构造 |
|---|---:|---:|---:|---:|---:|---:|
| 全仓 | 23,798 | 460 | 450 | 23,919 | 469 | 449 |
| main.rs | 7,443 | 397 | 397 | 7,425 | 410 | 395 |
| northstar-arch | 976 | 33 | 32 | 1,033 | 38 | 33 |
| HAL 外 | 22,822 | 427 | 418 | 22,886 | 431 | 416 |

本片结果：全仓构造 `450 -> 449`，下降 1；HAL 外构造 `418 -> 416`，下降 2；
main 构造 `397 -> 395`，下降 2。HAL 增加了固定 FPU ABI 存储和受限操作，但通过
合并内部更新块把新增 unsafe 控制在一处；服务 crate 的 `forbid(unsafe_code)` 未回退。
全仓构造占当前 Git 跟踪 Rust 非空行 `449 / 23,919 = 1.88%`，HAL 外为
`416 / 23,919 = 1.74%`。

## 验收证据

- `cargo test --manifest-path kernel/northstar-arch/Cargo.toml`：4 passed，0 failed；
  doc tests 0 passed。
- `cargo test --manifest-path kernel/northstar-kernel-core/Cargo.toml`：54 passed，
  0 failed；doc tests 0 passed。
- `cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml
  --target x86_64-unknown-none`：通过；仅报告已有 `zero_frame` dead-code 及条件
  feature 导致的 FPU 导入 unused warning，未扩大历史 lint 修复范围。
- `bash kernel/northstar-arm64-boot/run-qemu.sh`：release build 通过，输出
  `Northstar ARM64 boot OK`、能力闭环、evidence gate、GICv2 timer+uart、定时器
  ticks 和 `ARM64 UART RX byte=69`；`QEMU_EXIT=124` 是既有常驻循环 timeout 收尾。
- `bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh`：最终
  `34 passed, 0 failed`，10 个 host suites + core、23 个 QEMU scenarios。
- `bash tools/check-unsafe-security-boundary.sh`：
  `UNSAFE_SECURITY_BOUNDARY_OK non_hal_security_surface=0`。
- `git diff --check`：通过。

本片不修改 `main` 分支，整分支合并继续 HOLD。
