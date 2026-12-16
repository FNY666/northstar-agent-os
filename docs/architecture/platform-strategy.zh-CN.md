# Northstar 平台战略：多芯片、多平台与多应用生态（2026-12-11）

> 状态：方向文档，不是已交付能力。v0.5b 只实现了 Linux 上的 namespace 隔离后端；本文说明“任何芯片、任何平台、任何平台的软件 App”这个目标需要哪些层，以及哪些事情现在还不能声称已经做到。

## 1. 目标拆解

“任何芯片都可以搭载”“支持所有平台”“支持任何平台的软件 App”是三个不同的问题，不能用一个 `unshare` 或一个容器运行时同时回答：

| 目标 | 真正需要的能力 | 当前状态 |
| --- | --- | --- |
| 任何芯片 | 架构无关的源码、明确的 ABI、启动固件、驱动、移植与 CI | 代码不写死 x86_64/aarch64；仅 aarch64 实测，x86_64 已加入 CI 矩阵 |
| 任何平台 | 每个平台自己的进程、内存、文件系统、设备、网络原语 | 只有 Linux 后端；Windows/macOS/BSD 未实现 |
| 任何平台的软件 App | 各平台的加载器、ABI/系统调用翻译、框架与系统服务桥 | 未实现；不能把 Linux ELF 支持等同于 Windows/macOS/Android 支持 |
| 自研 OS | Northstar 自己的内核 ABI、调度器、地址空间、IPC、文件系统和能力模型 | 长期方向；当前是运行在 Linux 宿主上的内核组件，不是完整自研内核 |

“任何”是方向，不是今天的完成声明。工程上必须把目标拆成可验证的后端和适配器，每个后端报告自己的支持矩阵；缺失能力时明确拒绝，不能静默降级。

## 2. 分层架构

```text
┌─────────────────────────────────────────────────────────────┐
│ 应用层：Northstar 原生 App / Linux ELF / Windows PE / ...    │
├─────────────────────────────────────────────────────────────┤
│ ABI 适配层：加载器、syscall 翻译、图形/音频/输入/网络服务桥  │
├─────────────────────────────────────────────────────────────┤
│ Northstar 内核接口：进程、地址空间、文件、IPC、能力、调度    │
├─────────────────────────────────────────────────────────────┤
│ 隔离后端：Linux namespace / Windows Job+AppContainer / ...   │
├─────────────────────────────────────────────────────────────┤
│ 硬件抽象：CPU 架构、启动、内存、中断、设备、定时器           │
└─────────────────────────────────────────────────────────────┘
```

关键原则：**隔离后端与 ABI 适配器正交**。一个 Windows PE 兼容进程仍然要受 Northstar 的进程策略、资源策略和审计约束；不能因为“用了 Wine/虚拟机/兼容层”就绕过内核治理。

## 3. 多芯片策略

### 3.1 当前可验证的架构

| 架构 | 当前状态 | 说明 |
| --- | --- | --- |
| aarch64/arm64 | 已实测 | 本机 Linux 6.18.38+，namespace、Landlock、seccomp 测试通过 |
| x86_64/amd64 | 代码支持，CI 待远端验证 | seccomp 有 x86_64 syscall 表；Landlock 通用 syscall；namespace 常量共用；`ubuntu-latest` CI 覆盖 |
| 其他 64 位架构 | 未验证 | 需要 syscall 表、ABI、页大小、启动和工具链移植；不能仅靠“Python 能跑”宣称支持 |

架构无关的做法：

- 不在业务代码里写死 CPU 指令、寄存器或页表布局。
- 系统调用号、audit arch、namespace 标志、Landlock ABI 按平台/架构显式建模。
- 每个后端启动时做能力探测；未知架构返回“不可用”，而不是猜测编号。
- CI 至少覆盖 x86_64 与 aarch64；新增架构必须有真实 runner 或硬件，不以交叉编译代替运行测试。

### 3.2 长期架构范围

RISC-V、LoongArch、ARM32 等是否支持，取决于内核移植、工具链、驱动和真实硬件测试，而不是取决于 Python 包能否安装。Northstar 的架构策略应是“先定义 ABI 和移植接口，再逐个架构实现”，而不是一次性承诺所有指令集。

## 4. 多平台后端

| 平台 | 进程/资源原语 | 文件系统边界 | 系统调用/行为边界 | 状态 |
| --- | --- | --- | --- | --- |
| Linux | clone/fork、PID/user/mount namespace、cgroup v2 | Landlock、mount namespace | seccomp-BPF | v0.5b 已实现 |
| Windows | CreateProcess、Job Objects、restricted token | AppContainer、文件系统虚拟化 | Win32/NT 过滤、mitigation policies | 未实现 |
| macOS | posix_spawn、launchd、process groups | App Sandbox/seatbelt、sandbox profiles | seatbelt、代码签名与 entitlement | 未实现 |
| FreeBSD | fork、jails、rctl | jails、Capsicum | Capsicum capability mode | 未实现 |
| 裸机/Northstar 原生 | 自研调度器、地址空间、IPC | 自研 VFS/挂载模型 | 自研 syscall ABI | 未实现 |

共同接口应是语义接口，例如：

```text
launch(argv, filesystem_policy, process_policy, resource_policy, app_profile)
  -> process_handle | Unsupported
```

而不是把 `CLONE_NEW*`、Job Object 标志或 seatbelt 规则泄漏到上层。后端返回 `Unsupported` 时，上层必须明确拒绝或选择用户批准的其他策略，不能“先跑起来再说”。

## 5. 多应用生态

### 5.1 原生 Northstar 应用

长期优先级最高。需要：

- Northstar 原生可执行格式或明确的 ELF/PE 封装约定；
- 稳定的 syscall/ABI 版本；
- 能力模型与权限声明；
- 原生窗口、输入、音频、文件选择器、网络与 IPC 接口；
- 包格式、签名、依赖与更新机制。

当前尚未定义完整原生 ABI，因此不能把现有 Linux 进程包装称为“Northstar 原生应用”。

### 5.2 兼容运行时

| 应用格式 | 适配层 | 主要难点 |
| --- | --- | --- |
| Linux ELF | ELF loader、Linux syscall 兼容、动态链接器、`/proc`/`/sys`/`/dev` 视图 | glibc/musl 差异、ioctl、图形、systemd/D-Bus 依赖 |
| Windows PE | PE loader、Win32/NT 翻译、注册表、COM、DirectX/图形桥 | 系统调用面大、驱动与反作弊、图形/音频 |
| macOS Mach-O | Mach-O loader、Mach IPC、Cocoa/Metal/CoreAudio 桥 | 框架闭源、代码签名、Metal 与辅助功能 |
| Android APK | ART/Dalvik、Binder、Android framework 服务 | 运行时、权限模型、图形与传感器 |
| Web/WASM | 浏览器/WASM 运行时、DOM/网络/存储能力桥 | 浏览器安全模型、能力授权、性能 |

兼容层必须报告支持子集：例如“支持控制台 Python 脚本，不支持 GUI/COM/驱动”。未实现的 API 返回明确错误，不能静默替换成语义不同的实现。

### 5.3 隔离与兼容的组合

同一个应用可以在不同隔离后端上运行：

```text
Northstar 策略（能力/资源/审计）
  ├─ Linux namespace + Landlock + seccomp
  ├─ Windows Job Object + AppContainer
  ├─ macOS sandbox profile
  └─ WASM 能力沙箱
```

但“能运行”不等于“安全”或“等价”。每个组合都需要独立的威胁模型、测试和性能数据；不能因为某个平台有兼容层，就默认它提供与其他平台相同的隔离强度。

## 6. 阶段路线

| 阶段 | 目标 | 验收 |
| --- | --- | --- |
| v0.5b（当前） | Linux L/I/T namespace、私有 `/proc`、Landlock/seccomp 组合 | 真实测试通过；失败即拒绝 |
| v0.5c | rootfs 构建、只读系统树、`pivot_root` | 目标不再直接看到宿主根文件系统 |
| v0.6 | 把 Linux 后端抽象为 `PlatformLauncher` 接口 | 上层不依赖 `unshare` 标志；后端能力可查询 |
| v0.7 | Northstar 原生 ABI 最小原型 | 能启动一个不依赖 Linux syscall 的最小进程 |
| 后续 | Windows/macOS/BSD 后端、ELF/PE/Mach-O/APK/WASM 适配器 | 每个后端有独立 CI、支持矩阵和安全评估 |

路线顺序的理由：先把进程/挂载/系统调用边界和失败语义做对，再替换宿主后端；否则“跨平台”只会变成在不同平台上重复同样的静默降级。

## 7. 风险与诚实边界

- **性能**：ABI 翻译、图形桥和系统调用拦截可能带来显著开销；必须测量，不能用“能启动”代替可用性。
- **驱动与图形**：任何平台的应用生态都依赖 GPU、音频、输入、打印、辅助功能等系统服务；这些不是 namespace 能解决的。
- **安全**：兼容层通常扩大攻击面；每个适配器都需要独立的沙箱、权限最小化和漏洞响应。
- **许可与分发**：兼容运行时的许可证、代码签名、专利和商店政策需要单独评估。
- **测试成本**：每个平台/架构组合都需要真实 runner；没有运行测试的“支持”不算支持。
- **当前不声称**：Northstar 还没有完整自研内核，也没有 Windows/macOS/Android 兼容层；v0.5b 只证明 Linux 上的 L/I/T 隔离协议可运行。

## 8. 与 v0.5b 的关系

v0.5b 是这条路线的最小可验证切片：它把“进程树、私有 `/proc`、文件系统限制、系统调用过滤、资源归属、失败即拒绝”这些语义固定下来。后续多平台/多应用工作应复用这些语义和测试方法，而不是重新发明一套“看起来能跑”的封装。

相关文档：

- [namespace launcher](namespace-launcher.zh-CN.md)：L/I/T 伪代码与 Linux 实现边界。
- [namespace 隔离评估](namespace-isolation-evaluation.zh-CN.md)：权限矩阵与实验。
- [Agent OS 内核](agent-os-kernel.zh-CN.md)：进程、调度与监督层。

## 9. 2026-12-16 原生内核进展与公开 OS 研究

本文开头的“裸机/Northstar 原生未实现”是 2026-12-11 的历史状态。当前 `native/kernel-x86_64-v0` 已有从零实现、通过 QEMU 验证的 x86_64 BIOS 启动路径。它支持单核、CPL3、独立页表、有限进程与 IPC、ATA PIO 和 FAT16 append-only 子集；不是完整通用 OS，也未实现 ARM 原生启动或驱动后端。

本轮检索覆盖公开 OS 官方文档、GitHub 项目与 OSDev 论坛，未进入需要认证的私人群聊。以下结论服务于当前内核演进，不把所有公开软件生态当作已完成支持：

- [Zircon](https://fuchsia.dev/fuchsia-src/concepts/kernel) 将进程、线程、VM、IPC 和等待作为内核接口，驱动与文件等服务可在用户态。Northstar 应保留自研原生 ABI，后续把驱动隔离到有明确权限的用户态服务，而不是让兼容运行时直接访问 ATA 端口。
- [Linux 稳定 ABI 文档](https://docs.kernel.org/admin-guide/abi-stable.html) 将接口兼容与具体版本分开声明。Northstar 原生 syscall、结构布局、错误码和对象生命周期需要自己的版本契约；不能把 Linux ABI 的承诺直接移植为自己的承诺。
- [Windows 官方兼容修复文档](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/deployment/compatibility/creating-a-custom-compatibility-fix-in-compatibility-administrator) 按应用匹配并拦截、转换 API，必要时模拟旧 OS 行为。Northstar 的兼容运行时也应显式绑定应用身份、运行时版本和支持子集，不能对任意 PE 宣称通用兼容。
- [AArch64 System V ABI](https://github.com/ARM-software/abi-aa/blob/main/sysvabi64/sysvabi64.rst) 依赖 AAPCS64，并将 Linux 定义为具体平台。ARM 宿主运行 QEMU 或 x86 交叉工具链，不等于实现 ARM 原生内核。
- [Unikraft](https://github.com/unikraft/unikraft) 的模块化 `arch/drivers/lib/plat` 结构值得借鉴。Northstar 先完善块设备边界、最小原生 ABI 与显式兼容层，再按需引入组件，不把 Linux 容器 facade 当作自研 OS。

当前工程优先级仍是原生 x86_64 内核的性能、故障恢复和冷启动验收。FAT 元数据范围提交已减少真实设备命令，但尚无物理硬盘 P50/P95、崩溃原子事务、LBA48、DMA、异步 IRQ 或通用 VFS。后续顺序是先引入明确的块设备与能力对象，再实现独立 ARM 平台后端；每个平台分别报告支持矩阵和真实运行测试。

相关实现资料：[FAT16 与 ATA PIO 性能审查](fat16-ata-performance-review.zh-CN.md)、[原生内核原型](native-kernel-prototype.zh-CN.md)。
