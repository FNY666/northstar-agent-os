# Northstar 同化式 Agent OS：Android 宿主方案

> 状态：方向提案，非当前能力声明。基线：公开主线 `a36864a84bc28b04a4dbe037ee38b4e7da96cdf7`（2026-12-21）。本提案定义“Android 仍在底层、Northstar 接管用户体验与 Agent 治理”的第一条可验证路线；不授权刷机、解锁真实设备或让模型默认获得 root。

## 1. 产品定义

**Northstar Agent OS 是运行在宿主平台上的 Agent 控制与执行系统：它统一设备上的 Agent 身份、任务、权限、执行、恢复和审计；宿主 OS 仍负责启动链、内核、驱动和硬件服务。**

在 Android 上，第一阶段目标是：Android 继续运行，但 Northstar 可成为设备主界面与 Agent 工作入口；工作负载始终受 Northstar 的工具策略和 Android 的应用沙箱约束。这里的“同化”是用户体验与系统管理层的整合，不是 Android Linux kernel 被 Python 组件替换，也不是一个 APK 获得整机 root。

### 术语约定

- **Host OS**：现有 Android/Linux/Windows/macOS 等底层平台。
- **Northstar Agent OS**：身份、策略、任务状态、工具授权、审计、恢复与 UX 组成的系统层。
- **Northstar Execution Kernel**：现有 `northstar-kernel` 的准确定位；它是 Host OS 上的用户态进程表、准入调度器和 POSIX 子进程监督器，不是传统 kernel-mode OS 内核。
- **Privileged Broker**：可选、可信、最小化的宿主能力代理。它可以持有少量平台特权，但只暴露按操作、资源、参数摘要和时限约束的窄 API；模型、MCP server 和 Agent worker 不继承 root。
- **Agent Workload**：模型调用、工具服务器、脚本和子 Agent；默认不可信、非特权、可被终止，授权由控制面逐次核验。
- **AOSP-based Northstar distribution**：未来可能的 Android 系统镜像/发行版，仍使用 Android/AOSP 内核、HAL 和兼容层；它不等同于 Northstar 自研通用 OS kernel。

## 2. 三种“同化”模式

| 模式 | Android/Host 保留什么 | Northstar 获得什么 | 定位 |
|---|---|---|---|
| **M1：受管表层** | Android kernel、HAL、framework、系统服务和应用沙箱全部保留 | 自定义 Home/Launcher、设备策略控制器、Agent UI、run/workload 管理；可用 Lock Task 做单用途体验 | 推荐原型；无需先造 OS kernel，但专用设备预配通常要求设备受管 |
| **M2：Android 深度集成** | AOSP/Linux kernel、HAL、ART、兼容 API 继续提供设备基础能力 | 将 Northstar 服务、权限策略和系统 UI 集成进自定义系统镜像；更像“Northstar OS powered by Android” | M1 证明价值后再做；需要 OEM/设备 HAL、构建、签名、更新与恢复策略 |
| **M3：独立 guest/dual boot/自研 OS** | Android 作为 Host 或另一个可启动系统存在 | 独立用户空间/内核边界，或真正的新启动系统 | 不作为当前第一阶段；成本与硬件兼容面最大，需独立立项 |

不能同时承诺“Android 原封不动运行”“Northstar 具有不受 Android 限制的系统权力”和“无需预配/重启/设备厂商支持”。三者并不兼容。若 Android 仍在运行，Northstar 的权限必须通过 Android/DPC/系统服务接口获得；若要替换启动和系统分区，就进入系统镜像/启动链工作，Android 不再是原封不动的 Host。

## 3. 推荐分层

```text
硬件 / Boot ROM / OEM bootloader / Verified Boot
                 │
Android Linux kernel + vendor drivers + HAL + framework + ART
                 │
Northstar Device Shell（M1 自定义 Home / 设备 UI）
                 │
Northstar Control Plane：principal / policy / approval / budgets / audit / resume
                 │
Northstar Privileged Broker（可选；窄能力 API，不转交 root shell）
                 │
Northstar Agent Workloads：非特权、按 run 隔离、可撤销、可审计
```

### AVF：可选工作负载隔离候选，不是系统接管层

Android Virtualization Framework（AVF）允许受保护虚拟机（pVM）与 Android Host 并行运行；AOSP 参考实现使用 pKVM/crosvm，并提供 Microdroid guest。AOSP 当前文档称 AVF 只支持 ARM64；其 Java API 是可选 API，不属于 bootclasspath。因此它可能成为**受支持设备上的 Agent Workload 隔离后端**，但不能作为 M1 Home/DPC 的依赖，也不能假设普通 APK 在所有 Android 设备都能调用。

AVF 不会让 Northstar 接管 Android 的 Launcher、系统服务或设备管理权；它只是 Host OS 下的 guest 执行环境。文件、Binder、网络、生命周期、测量/证明和 API 权限还需要单独验证。Phase 1 先验证 managed-device shell；Phase 2 才探测 AVF 能力，若 guest/API 不可用就标记 unsupported，不静默退回成同等隔离。Agent workload 在 AVF guest 里仍不运行 root，除非一个单独、可审查的 guest policy 明确需要。

### 权限红线

1. **root 不是 Agent 默认身份。** 如果将来系统服务需要特权，它必须和模型/工具进程分 UID、分进程、分接口；不能把 `uid=0`、root shell、ADB root 或通用任意命令暴露给模型。
2. Broker 只接受 schema 化操作，例如“打开获准应用”“读取一个已授权状态”“执行指定策略动作”；不接收模型生成的任意 shell 字符串。
3. 每个高影响操作绑定 `principal + delegator + target + operation + canonical arguments digest + policy revision + expiry + one-time nonce`；操作执行前重新核对目标状态，拒绝过期、参数漂移、重复消费和跨应用/跨 profile 访问。
4. UI 上的同意、MCP `elicitation.accept` 或模型自报“用户同意”不是认证。需要真人确认时，使用宿主可信 UI 或服务端可验证的 out-of-band 回调；审计应分别记录“请求、审批来源、绑定摘要、执行结果”。
5. Workload 默认断网/最小网络；Host 系统更新、OTA、设备管理权和恢复路径不由模型写入或修改。

## 4. 当前仓库与目标的差距

| 范围 | 当前仓库能做/声明什么 | Android 同化目标要求什么 |
|---|---|---|
| Agent loop / 治理 | Python runtime 有 permission gate、预算、工具、MCP、审计、checkpoint 等 | 需要明确 Android app/service 如何承载或连接 runtime，并绑定 Android user/profile/device principal |
| `northstar-kernel` | Linux/POSIX 用户态进程监督；可选 cgroup、Landlock、seccomp、namespace、rootfs | 需要平台适配器；Android 的普通 app sandbox、DPC 和特权 system service 不能直接假定等价于 Linux CLI 后端 |
| Android UX | 当前没有 Android app、Launcher 或 DPC 项目 | 新增独立 Android 原型；设备所有者预配、Home 入口、Lock Task/退出恢复必须有真实 emulator 测试 |
| 特权控制 | 当前主线没有生产级 Android root broker | 必须先从非特权 DPC/平台 API 开始；未来 OEM/system image 需要签名权限及 threat model |
| OS/firmware | 没有自有 boot chain、kernel-mode scheduler、驱动、HAL、VFS 或原生 app ABI | 若走 M2/M3，要单独解决 build/sign/OTA/recovery、硬件矩阵、供应链和回滚 |

README 当前把 Northstar 定义为 “a small agent runtime”，而组件文档把 `northstar-kernel` 解释为 process kernel；[platform strategy](platform-strategy.zh-CN.md) 则把自研 OS、跨平台后端和 App 兼容列为尚未实现的长期方向。**仓库真正需要统一的首先是产品边界和术语，不是立即把 Linux 进程监督器改写成传统 OS 内核。**

此外，公开快照有文档漂移：kernel README 头部仍标 v0.8，而 agent-os-kernel 架构文档/current-status 描述了 v0.9 durable journal。新路线应将能力状态从“版本叙述”收敛到一张当前 capability matrix。

## 5. 第一阶段路线与验收门

### Phase 0：冻结产品定义和威胁模型

- 写清 Host OS、Agent OS、Execution Kernel、Privileged Broker、Agent Workload 五个术语。
- 明确 M1 是第一个目标，M2/M3 不是当前交付承诺。
- 画出信任边界、principal/delegation 流程、默认权限、断网策略、升级/恢复责任。
- **验收**：文档逐项回答“谁能启动谁、谁能读写什么、谁授予权限、谁记录执行事实、失败如何停机/恢复”；不得用“root 默认”替代具体授权。

### Phase 1：Android emulator 的 M1 managed-device spike

- 实现一个最小 Android Home/Launcher + DPC prototype；使用 Android 官方 fully managed / dedicated device 机制，不要求真实手机刷机。
- 只做：Northstar Home 可启动、展示状态/任务、把工作请求交给一个非特权 runtime endpoint；不做任意 system shell、绕过 Android app sandbox 或 root worker。
- 首先验证部署约束：Device Owner / managed provisioning 是否要求 factory reset、哪些 API 仅对 DPC 开放、Lock Task 如何退出/恢复。
- **验收**：emulator 能从干净状态完成预配；Northstar Home 启动并在 allowlist 内工作；任务进程以非 root UID 运行；host policy 能拒绝越权操作；杀死/重启 Northstar 后 Android 可恢复；日志给出可解释的拒绝与状态。

### Phase 2：最小 Agent execution bridge

- 复用现有 runtime/contract 语义，不复制第二套 policy engine；把设备 principal、app/user/profile、run id 绑定进请求和 receipt。
- 所有 Android 特权能力经窄 Broker API；Agent 进程不持有 Broker credential/UID。
- 单独探测 AVF 是否可用；只有目标设备确实支持 AVF 且授权 API 可用时，才评估 pVM/Microdroid 作为 workload backend。记录 Android app sandbox 与 AVF pVM 两种 backend 的隔离证据；强隔离被请求但 AVF 不可用时 fail-closed，不静默冒充同等隔离。
- **验收**：重放、跨 profile、参数漂移、过期授权、tool output prompt injection、取消/超时均有负向测试；审批不是模型可伪造字段；未知执行结果进入 reconciliation。AVF backend 只有在真实受支持的 ARM64 emulator/device 上通过 active probes 后才可标为 verified。

### Phase 3：决定是否做 AOSP system image

只有 Phase 1/2 显示 DPC/公开 Android API 无法满足明确的产品需求时，才开启 M2。先做 emulator/AOSP image 的 build、签名、AVB 状态、OTA 与 recovery spike；任何真实手机刷写前必须有设备恢复方案、数据备份和用户显式授权。

### Phase 4：单独评审独立 OS/内核

自有 kernel、boot chain、drivers、HAL、VFS、系统服务和 App ABI 是一个新产品/长期研究线，不是 `northstar-kernel` 的自然升级。只有有明确设备/应用/安全需求、团队和持续硬件验证能力时才开工；必须独立预算、版本路线和风险评估。

## 6. 不在当前范围

- 不把 Agent workload 设为 root 或给予任意 root shell。
- 不刷写、解锁 bootloader、改 AVB/启动分区或清除任何真实 Android 设备。
- 不声称 Android、Windows、macOS、iOS、Linux 应用可被统一运行；不声称有通用兼容层。
- 不立即重命名所有仓库/包/组件；先稳定术语，再评估是否需要兼容性迁移。
- 不因拥有一个进程监督器就声称具备完整 OS、完整 VM 或生产级隔离。

## 7. 官方依据

- [AOSP architecture overview](https://source.android.com/docs/core/architecture)：Android 有 App、Framework、system services、ART、HAL、native components 和 kernel 多层；kernel 单独不构成设备平台。
- [Android dedicated devices](https://developer.android.com/work/dpc/dedicated-devices)：专用设备 API 面向 fully managed device；custom Home app 可与 Lock Task 等机制组合，通常由管理员组件控制。
- [DevicePolicyManager API](https://developer.android.com/reference/android/app/admin/DevicePolicyManager)：Device Owner 是可跨设备施加策略的强 DPC 类型；Managed Provisioning 有教育/同意流程。
- [Android Verified Boot](https://source.android.com/docs/security/features/verifiedboot)：从硬件保护的信任根验证 boot、system、vendor 等分区，并包含 rollback protection。
- [Android Virtualization Framework overview](https://source.android.com/docs/core/virtualization)：AVF 提供与 Host Android 并行的 pVM/Microdroid 执行环境；官方文档注明当前仅 ARM64 支持且 Java API 为可选能力。

官方文档说明 API/平台边界，不证明本提案原型已实现或通过安全验证。
