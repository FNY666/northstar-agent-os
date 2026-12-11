# Northstar Kernel Control Core（原型）

这是 Northstar 自研 OS 内核控制面的 freestanding Rust 核心切片，独立于 AgentOS runtime。`src/lib.rs` 以 `no_std` 和固定容量表实现内建 root principal、task 生命周期 syscall 分发、显式 actor/target 审计记录，以及容量耗尽时的 fail-closed 行为。

## 这一步实现了什么

- `Kernel::boot()` 内部建立固定 ID 为 `1` 的 `OsRoot` principal 和 root 控制 task。这个主体属于 Northstar 内核模型，不读取或改变 Linux UID/POSIX 权限，也不等同于 `AgentOSPrincipal.root()`。
- task 由 root 创建，带有独立 principal、父 task、task class 和 `job_id`、`run_id`、`session_id` 关联号。关联号只是记录字段，不构成权限凭据。
- syscall dispatcher 从内核 task 表解析 actor principal；调用请求不能自报或覆盖 actor。`SyscallContext` 的字段和构造器不对外开放，因此外部 safe Rust 调用方无法伪造 dispatcher 所需的 caller 身份。skill principal 仅可检查自身、正常退出或报告自身故障，不能创建、启动、查看或终止其他 task。
- 每个 syscall 的成功或拒绝都会记录 actor、target、操作、结果和 run/job/session 关联。审计表或 task 表耗尽时，不做半提交；审计容量耗尽后控制面封闭，避免无审计继续执行。
- task 状态切换为 `Ready → Running → Exited | Terminated | Faulted`。单个 skill/task 故障只更新该 task 及对应记录，不修改其他 task 或 root。

## 明确不代表什么

目前仓库没有 Northstar 的硬件启动链、CPU 特权级/陷入处理、调度器、页表与内存管理或设备驱动。本目录是可编译、可测试的 freestanding 内核控制面核心，不是可启动的完整 OS。当前 task 状态是内核表中的控制面状态；它不启动真实程序、不发送宿主进程信号、不执行 Linux syscall，也不证明已有物理进程已停止。

`SyscallContext` 工厂目前只对本 crate 内部可见，预留给未来架构 trap-entry/调度器接线；在实际内核入口建立之前，编译期拒绝外部 safe Rust 伪造身份、以及单元测试，都只验证核心 API/策略，不等于 CPU 硬件隔离或抗恶意机器码的安全边界。不能把 Python 同进程 principal、Linux `root`、systemd scope 或本原型宣称为已上线的 OS root/硬件边界。

## 独立验证

在此目录运行：

```sh
./verify.sh
```

脚本使用本机 `rustc` 先编译无标准库 library，再确认外部 safe Rust 不能构造 syscall caller context，最后运行内嵌单元测试；不下载依赖，也不写入仓库构建产物。

## 后续顺序

1. 在独立 Northstar OS 启动/架构层接入 trap context、任务调度与实际 task/process 生命周期，并用目标系统执行证据验证权限边界。
2. 再由受信任 adapter 将 JobQueue reservation 映射为内核 task；分别保留 JobQueue 的作业事实、Durable Run 的 lease/fencing 事实和 session transcript 的主体关联，不让这些应用层身份授予内核 root。
3. 对不可信 skill 的入口继续采用显式 syscall/IPC 与最低能力；失败或执行结果不确定时隔离为未知状态，不静默重放。
