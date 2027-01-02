# KERNEL-INTEGRATION-ARM64-10：第六批 x86 unsafe 迁入 HAL（页表失效与 NX 状态）

## 范围与起始盘点

第十片基于提交 `f9d3b87ecffedb318a189350b9fc795b8b993d4b`，分支为
`native/kernel-x86_64-v0`。开始前确认工作树干净，并创建了时间戳工作树备份。
本片不修改 `main` 分支，整分支合并继续 HOLD。

统计只包含 Git 跟踪的 `kernel/**/*.rs`，排除 target、Cargo.lock 和备份目录。第九片基线为全仓
476 个 unsafe 构造、HAL 外 451 个、`main.rs` 430 个。

### 四类候选盘点

| 候选类别 | 盘点结论 | 本片处理 |
|---|---|---|
| 页表 | 页表构造、PTE 写入、CR3、用户权限和帧所有权混合，不能把 raw pointer 或任意物理地址交给 HAL | 选择受限页表架构状态子类 |
| 物理帧 | 与 E820、分配/回收、清零和所有权绑定，任意物理地址接口会扩大权限 | 不迁移 |
| 任务表 | 任务表含调度、地址空间、FPU、文件表和资源回收策略 | 不迁移 |
| 能力/证据状态 | 属于内核策略和测试观测状态，不是硬件状态 | 不迁移 |

本片选择页表类别中的两个架构状态子类：固定用户窗口的 TLB `invlpg`，以及 NX 所需的
CR0.WP/IA32_EFER.NXE 控制。二者均不需要 HAL 接收指针、物理地址、页表句柄或任务句柄。
页表构造和 PTE 写入仍保留在 main，由内核策略代码负责验证帧所有权和权限。

## 迁移实现与安全边界

`northstar-arch::x86_64` 新增：

- `user_page_address_valid(address)`：只接受 `0x4000_0000 .. 0x4020_0000` 用户窗口内的 4 KiB 对齐虚拟地址；
- `invalidate_user_page(address)`：输入不满足固定窗口和对齐条件时立即返回 `false`，合法输入才执行 `invlpg`；接口不接收物理地址或指针；
- `enable_nx_if_supported()`：只操作固定的 CR0.WP 和 IA32_EFER.NXE 架构位，CPUID 能力检测和 MSR 编号均固定，不接收调用方地址、端口或状态指针。

main 的 demand-zero 映射和 heap 回收路径改用受限 `invalidate_user_page`。原先 main 中
NX/CR0/EFER 控制的 3 个 unsafe 块合并迁移为 HAL 内 1 个 unsafe 块。保留的 HAL unsafe
块均有 `SAFETY` 注释，说明固定地址窗口、固定 MSR 和无调用方指针不变量。

负向测试
`user_page_invalidation_boundary_rejects_unaligned_and_outside_addresses` 覆盖窗口外、窗口
上界、未对齐地址，并确认窗口首地址和最后一个合法页可接受。当前 ARM64 主机上的 arch
测试只编译运行架构无关测试；尝试以 `x86_64-unknown-linux-gnu` 链接 x86 host 测试时，
本机 `cc` 为 AArch64 linker，拒绝 `-m64`，因此该次 host test 链接失败，未将其包装为通过。
负向测试代码本身在 x86_64 cfg 下存在；x86 freestanding、native QEMU 和 x86 native acceptance
均通过，实际执行路径覆盖了受限接口。

## unsafe 绝对数与分布

最终 Git 跟踪 Rust 统计：

| 范围 | 非空行 | 含 unsafe 关键词行 | unsafe 构造 |
|---|---:|---:|---:|
| 全仓 | 23,577 | 503 | 475 |
| `main.rs` | 7,527 | 445 | 427 |
| `northstar-arch` | 671 | 28 | 27 |
| HAL 外 | 22,906 | 475 | 448 |
| `northstar-kernel-core` | 6,388 | 11 | 5 |
| `northstar-arm64-boot` | 81 | 3 | 0 |

相对于第九片基线：

```text
全仓构造：476 -> 475，下降 1
HAL 外构造：451 -> 448，下降 3
main.rs：430 -> 427，下降 3
northstar-arch：25 -> 27，增加 2（受限 invlpg 与 NX 状态接口）
```

全仓 unsafe 构造占比为 `475 / 23,577 = 2.01%`，HAL 外构造占比为
`448 / 23,577 = 1.90%`。服务 crate 的 `forbid(unsafe_code)` 未回退；历史 clippy lint
本片未扩大修复范围，仅报告统计。

## 验收证据

- `cargo test --manifest-path kernel/northstar-arch/Cargo.toml`：`4 passed, 0 failed`；doc tests `0 passed`。由于当前执行主机为 AArch64，x86 cfg 专属边界测试未在该 host binary 中列出。
- `cargo test --manifest-path kernel/northstar-arch/Cargo.toml --target x86_64-unknown-linux-gnu`：未作为通过证据；目标链接阶段因本机 AArch64 `cc` 不支持 `-m64` 失败。
- `cargo test --manifest-path kernel/northstar-kernel-core/Cargo.toml`：`54 passed, 0 failed`；doc tests `0 passed`。
- `cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml --target x86_64-unknown-none`：通过。
- `bash kernel/northstar-arm64-boot/run-qemu.sh`：release build 成功；ARM64 capability/evidence、GIC、timer、UART marker 全部出现，UART RX `byte=69`；`QEMU_EXIT=124` 为既有脚本 timeout 收尾。
- `bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh`：`34 passed, 0 failed`，包括 `10` 个 host suites + core、`23` 个 QEMU scenarios。
- `bash tools/check-unsafe-security-boundary.sh`：`UNSAFE_SECURITY_BOUNDARY_OK non_hal_security_surface=0`。
- `git diff --check`：通过。

本片不修改 `main` 分支，整分支合并继续 HOLD。
