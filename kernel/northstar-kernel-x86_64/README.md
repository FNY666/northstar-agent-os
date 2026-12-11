# Northstar x86_64 最小可启动内核

这是一个独立的 BIOS 启动目标，用来把 `northstar-kernel-core` 控制面原型从“可编译的库”推进到可真实启动的 x86_64 内核镜像。路径不依赖 Linux 提权、宿主 UID 或 systemd：BIOS 加载扇区后，镜像自己的启动汇编切换到 32 位保护模式、建立 1 GiB identity map、启用长模式，再调用 freestanding Rust 内核入口。

## 构建与运行

需要 Rust stable、`x86_64-unknown-none` target、GNU binutils 和 QEMU x86 系统模拟器：

```sh
rustup target add x86_64-unknown-none
./kernel/northstar-kernel-x86_64/build.sh
./kernel/northstar-kernel-x86_64/run-qemu.sh
```

构建产物默认放在此目录的 `build/`：ELF 内核、原始 payload、512 字节 BIOS 引导扇区和 `northstar-kernel.img`（1.44 MiB floppy 镜像）。可通过 `NORTHSTAR_KERNEL_BUILD_DIR=/some/path` 指定其他构建目录，通过 `QEMU=/path/to/qemu-system-x86_64` 指定 QEMU。

成功启动时串口必须输出：

```text
NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1
```

内核入口检查当前 CS 的 CPL 为 0，并调用 `Kernel::boot()` 创建 Northstar 自己的 root principal 与初始控制 task。QEMU smoke test 要求 BIOS 冷启动真的到达该入口，并以 `isa-debug-exit` 的预期结果退出；仅检查 ELF 或编译成功不算通过。

## 能力边界

- 这是可在 BIOS/QEMU x86_64 环境中启动的最小 freestanding 内核入口，执行代码在 ring 0/CPL0；内核控制面在该内核地址空间中建立默认 `OsRoot` principal（ID 1）和 root 控制 task（ID 1）。这描述的是 Northstar 自研 OS 自己的权限模型，不是 Linux 宿主 root，也不是对已有 Android/Linux 设备的越狱。
- 现有核心的固定容量 task/principal/audit 表、root 权限策略、skill 权限拒绝、故障状态与 fail-closed 行为由 `northstar-kernel-core/verify.sh` 的单元/编译检查验证。
- 当前启动目标仍是单地址空间的硬件 bring-up：1 GiB identity mapping、一个静态启动栈和串口。尚无 IDT/异常恢复、用户态/CPL3、页分配器、内存保护隔离、调度器、真实 task image 执行、内核 syscall/trap dispatcher、持久化审计、文件系统、网络或设备驱动。`StartTask` 仍仅是控制面模型中的状态转换。
- 因此这一步可称为“真实进入 Northstar 的 x86_64 CPL0 内核入口，并初始化内核控制面”，不能称作“完整可用的 OS”或“已验证能隔离恶意 skill 的安全边界”。不可信 skill 的模型策略继续是默认非 root、仅限自身的 syscall 边界；要把它变成硬件安全保证，必须后续实现用户态、受信任陷入、隔离内存和任务切换，并在这些边界上做独立攻击性验证。

## 启动布局

- `src/boot_sector.S`：BIOS boot sector（签名 `0x55aa`），显式初始化实模式栈后按 1.44 MiB 软盘 CHS 几何读取 payload 所需的扇区（当前 2 个）到物理地址 `0x1000`；构建时写入扇区数，最多 120 个。
- `src/boot.S`：真实模式入口、保护模式切换、BSS 清零、最低限度的 PAE 页表和 64 位入口跳转。
- `src/main.rs`：无标准库内核入口、串口验收标记和 panic/halt 路径。
- `linker.ld`：将可加载部分固定在 `0x1000`，限制在 BIOS loader 可读取的 60 KiB 内。
