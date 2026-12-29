use std::env;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;

fn run(mut command: Command, label: &str) {
    let status = command
        .status()
        .unwrap_or_else(|error| panic!("failed to run {label}: {error}"));
    if !status.success() {
        panic!("{label} failed with {status}");
    }
}

fn target_tool(variable: &str, default: &str) -> OsString {
    let tool = env::var_os(variable).unwrap_or_else(|| default.into());
    println!("cargo:rerun-if-env-changed={variable}");
    tool
}

fn main() {
    let assembler_name = target_tool("NORTHSTAR_X86_AS", "x86_64-linux-gnu-as");
    let linker_name = target_tool("NORTHSTAR_X86_LD", "x86_64-linux-gnu-ld");
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"));
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"));
    let compat_build = env::var("NORTHSTAR_COMPAT_BUILD").ok().as_deref() == Some("1");
    if let Ok(value) = env::var("NORTHSTAR_COMPAT_BUILD") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_COMPAT_BUILD must be 0 or 1");
        }
    }
    let timer_test = env::var("NORTHSTAR_TIMER_PREEMPTION_TEST").ok().as_deref() == Some("1");
    let idle_test = env::var("NORTHSTAR_IDLE_TASK_TEST").ok().as_deref() == Some("1");
    let process_lifecycle_test =
        env::var("NORTHSTAR_PROCESS_LIFECYCLE_TEST").ok().as_deref() == Some("1");
    let user_fault_test_mode = env::var("NORTHSTAR_USER_FAULT_TEST").ok().as_deref() == Some("1");
    let elf_page_permissions_test = env::var("NORTHSTAR_ELF_PAGE_PERMISSIONS_TEST")
        .ok()
        .as_deref()
        == Some("1");
    let elf_page_permission_scenario = if elf_page_permissions_test {
        let scenario =
            env::var("NORTHSTAR_ELF_PAGE_PERMISSION_SCENARIO").unwrap_or_else(|_| "1".to_string());
        if !matches!(scenario.as_str(), "1" | "2" | "3") {
            panic!("NORTHSTAR_ELF_PAGE_PERMISSION_SCENARIO must be 1, 2, or 3");
        }
        Some(scenario)
    } else {
        None
    };
    let user_fault_test = user_fault_test_mode;
    let kernel_exception_test =
        env::var("NORTHSTAR_KERNEL_EXCEPTION_TEST").ok().as_deref() == Some("1");
    let frame_allocator_test =
        env::var("NORTHSTAR_FRAME_ALLOCATOR_TEST").ok().as_deref() == Some("1");
    let high_frame_test = env::var("NORTHSTAR_HIGH_FRAME_TEST").ok().as_deref() == Some("1");
    let demand_paging_test = env::var("NORTHSTAR_DEMAND_PAGING_TEST").ok().as_deref() == Some("1");
    let brk_test = env::var("NORTHSTAR_BRK_TEST").ok().as_deref() == Some("1");
    let agent_contract_test =
        env::var("NORTHSTAR_AGENT_CONTRACT_TEST").ok().as_deref() == Some("1");
    let agent_contract_lifecycle_test = env::var("NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_TEST")
        .ok()
        .as_deref()
        == Some("1");
    let agent_contract_audit_full_test = env::var("NORTHSTAR_AGENT_CONTRACT_AUDIT_FULL_TEST")
        .ok()
        .as_deref()
        == Some("1");
    let agent_contract_audit_integrity_tamper_test =
        env::var("NORTHSTAR_AGENT_CONTRACT_AUDIT_INTEGRITY_TAMPER_TEST")
            .ok()
            .as_deref()
            == Some("1");
    let bios_large_kernel_test =
        env::var("NORTHSTAR_BIOS_LARGE_KERNEL_TEST").ok().as_deref() == Some("1");
    if let Ok(value) = env::var("NORTHSTAR_BIOS_LARGE_KERNEL_TEST") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_BIOS_LARGE_KERNEL_TEST must be 0 or 1");
        }
    }
    let ata_pio_test = env::var("NORTHSTAR_ATA_PIO_TEST").ok();
    let fat16_test = env::var("NORTHSTAR_FAT16_TEST").ok();
    let fat16_user_abi_test =
        env::var("NORTHSTAR_FAT16_USER_ABI_TEST").ok().as_deref() == Some("1");
    let fat16_process_test = env::var("NORTHSTAR_FAT16_PROCESS_TEST").ok().as_deref() == Some("1");
    let serial_shell_test = env::var("NORTHSTAR_SERIAL_SHELL_TEST").ok().as_deref() == Some("1");
    let serial_console_value = env::var("NORTHSTAR_SERIAL_CONSOLE").ok();
    if serial_console_value
        .as_deref()
        .is_some_and(|value| !matches!(value, "0" | "1"))
    {
        panic!("NORTHSTAR_SERIAL_CONSOLE must be 0 or 1");
    }
    let serial_console = serial_shell_test
        || env::var("NORTHSTAR_SERIAL_SHELL").ok().as_deref() == Some("1")
        || serial_console_value.as_deref() == Some("1");
    let serial_shell_requested = serial_console || serial_shell_test;
    let runtime_test_build = timer_test
        || idle_test
        || process_lifecycle_test
        || user_fault_test_mode
        || elf_page_permissions_test
        || kernel_exception_test
        || frame_allocator_test
        || high_frame_test
        || demand_paging_test
        || brk_test
        || agent_contract_test
        || agent_contract_lifecycle_test
        || agent_contract_audit_full_test
        || agent_contract_audit_integrity_tamper_test
        || ata_pio_test.is_some()
        || fat16_test.is_some()
        || fat16_user_abi_test
        || fat16_process_test;
    if bios_large_kernel_test && (compat_build || runtime_test_build) {
        panic!("NORTHSTAR_BIOS_LARGE_KERNEL_TEST requires the default OS_ROOT shell build");
    }
    if compat_build
        && (serial_shell_requested
            || env::var("NORTHSTAR_FAT16_BOOT").ok().as_deref() == Some("1")
            || runtime_test_build)
    {
        panic!(
            "NORTHSTAR_COMPAT_BUILD cannot be combined with shell, FAT16, or runtime-test modes"
        );
    }
    let serial_shell = !compat_build && (serial_shell_requested || !runtime_test_build);
    if fat16_user_abi_test && fat16_test.is_some() {
        panic!("NORTHSTAR_FAT16_USER_ABI_TEST cannot be combined with NORTHSTAR_FAT16_TEST");
    }
    if fat16_process_test && (fat16_test.is_some() || fat16_user_abi_test) {
        panic!("NORTHSTAR_FAT16_PROCESS_TEST cannot be combined with another FAT16 test mode");
    }
    if serial_shell && (fat16_test.is_some() || fat16_user_abi_test || fat16_process_test) {
        panic!("NORTHSTAR_SERIAL_SHELL cannot be combined with another FAT16 test mode");
    }
    let fat16_boot = !compat_build
        && (env::var("NORTHSTAR_FAT16_BOOT").ok().as_deref() == Some("1")
            || fat16_test.is_some()
            || fat16_user_abi_test
            || fat16_process_test
            || serial_shell);
    if bios_large_kernel_test && (!fat16_boot || !serial_shell) {
        panic!("NORTHSTAR_BIOS_LARGE_KERNEL_TEST requires the default FAT16 OS_ROOT shell");
    }
    if let Some(scenario) = fat16_test.as_deref() {
        if !matches!(
            scenario,
            "valid" | "bad_volume" | "invalid_path" | "missing_file" | "volume_oob" | "no_device"
        ) {
            panic!("NORTHSTAR_FAT16_TEST must be valid, bad_volume, invalid_path, missing_file, volume_oob, or no_device");
        }
    }
    if let Some(phase) = ata_pio_test.as_deref() {
        if !matches!(phase, "write" | "verify" | "no_device" | "device_error" | "permanent_busy") {
            panic!("NORTHSTAR_ATA_PIO_TEST must be write, verify, no_device, device_error, or permanent_busy");
        }
    }
    if high_frame_test && !process_lifecycle_test {
        panic!("the high-frame test requires the process-lifecycle child ELF");
    }
    if [
        timer_test,
        idle_test,
        process_lifecycle_test,
        user_fault_test_mode,
        elf_page_permissions_test,
        kernel_exception_test,
        frame_allocator_test,
        demand_paging_test,
        brk_test,
        agent_contract_test,
        agent_contract_lifecycle_test,
        agent_contract_audit_full_test,
        agent_contract_audit_integrity_tamper_test,
        ata_pio_test.is_some(),
        fat16_boot,
    ]
    .into_iter()
    .filter(|enabled| *enabled)
    .count()
        > 1
    {
        panic!("kernel runtime test builds are mutually exclusive");
    }
    let boot_source = manifest.join("src/boot.S");
    let user_source = manifest.join(if fat16_user_abi_test {
        "src/user_tasks_fat16_abi.S"
    } else if fat16_process_test {
        "src/user_tasks_fat16_process.S"
    } else if process_lifecycle_test {
        "src/user_tasks_process.S"
    } else if user_fault_test {
        "src/user_tasks_fault.S"
    } else if elf_page_permissions_test {
        "src/user_tasks_permissions.S"
    } else if timer_test {
        "src/user_tasks_timer.S"
    } else if agent_contract_audit_full_test {
        "src/user_tasks_agent_contract_audit_full.S"
    } else if agent_contract_audit_integrity_tamper_test {
        "src/user_tasks_agent_contract_audit_integrity_tamper.S"
    } else if agent_contract_lifecycle_test {
        "src/user_tasks_agent_contract_lifecycle.S"
    } else if agent_contract_test {
        "src/user_tasks_agent_contract.S"
    } else {
        "src/user_tasks.S"
    });
    let child_source = manifest.join(if brk_test {
        "src/user_task_brk_child.S"
    } else if demand_paging_test {
        "src/user_task_demand_child.S"
    } else if user_fault_test {
        "src/user_task_fault_child.S"
    } else {
        "src/user_task_process_child.S"
    });
    let boot_object = out.join("boot64.o");
    let user_object = out.join("user_tasks.o");
    let child_object = out.join("user_process_child.o");
    let child_elf = out.join("northstar-process-child.elf");
    let linker_script = manifest.join("linker.ld");
    let user_linker_script = manifest.join("user_elf.ld");

    let mut assembler = Command::new(&assembler_name);
    assembler
        .arg("--64")
        .arg(&boot_source)
        .arg("-o")
        .arg(&boot_object);
    run(assembler, "GNU assembler for x86_64 boot entry");

    let mut user_assembler = Command::new(&assembler_name);
    user_assembler
        .arg("--64")
        .arg("-I").arg(manifest.join("src"))
        .arg(&user_source)
        .arg("-o")
        .arg(&user_object);
    run(user_assembler, "GNU assembler for CPL3 user task images");

    let mut child_assembler = Command::new(&assembler_name);
    child_assembler
        .arg("--64")
        .arg(&child_source)
        .arg("-o")
        .arg(&child_object);
    run(
        child_assembler,
        "GNU assembler for the preloaded process child ELF",
    );

    let mut child_linker = Command::new(&linker_name);
    child_linker
        .arg("-m")
        .arg("elf_x86_64")
        .arg("-T")
        .arg(&user_linker_script)
        .arg("--build-id=none")
        .arg("-o")
        .arg(&child_elf)
        .arg(&child_object);
    run(child_linker, "linker for the preloaded process child ELF");

    println!("cargo:rerun-if-changed={}", boot_source.display());
    println!("cargo:rerun-if-changed=src/four_pit.inc");
    println!("cargo:rerun-if-changed={}", user_source.display());
    println!("cargo:rerun-if-changed={}", child_source.display());
    println!("cargo:rerun-if-changed={}", linker_script.display());
    println!("cargo:rerun-if-changed={}", user_linker_script.display());
    println!("cargo:rerun-if-env-changed=NORTHSTAR_TIMER_PREEMPTION_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_IDLE_TASK_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_PROCESS_LIFECYCLE_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_USER_FAULT_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_ELF_PAGE_PERMISSIONS_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_ELF_PAGE_PERMISSION_SCENARIO");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_KERNEL_EXCEPTION_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_FRAME_ALLOCATOR_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_HIGH_FRAME_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_DEMAND_PAGING_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_BRK_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_AGENT_CONTRACT_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_AGENT_CONTRACT_AUDIT_FULL_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_AGENT_CONTRACT_AUDIT_INTEGRITY_TAMPER_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_BIOS_LARGE_KERNEL_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_ATA_PIO_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_FAT16_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_FAT16_USER_ABI_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_FAT16_PROCESS_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_SERIAL_SHELL_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_SERIAL_SHELL");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_SERIAL_CONSOLE");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_FAT16_BOOT");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_COMPAT_BUILD");
    println!("cargo:rustc-check-cfg=cfg(northstar_timer_preemption_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_idle_task_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_process_lifecycle_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_user_fault_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_elf_page_permissions_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_kernel_exception_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_frame_allocator_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_high_frame_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_demand_paging_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_brk_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_agent_contract_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_agent_contract_lifecycle_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_agent_contract_audit_full_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_agent_contract_audit_integrity_tamper_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_bios_large_kernel_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_ata_pio_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_fat16_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_fat16_user_abi_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_fat16_process_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_serial_shell)");
    println!("cargo:rustc-check-cfg=cfg(northstar_serial_console)");
    println!("cargo:rustc-check-cfg=cfg(northstar_fat16_boot)");
    if timer_test {
        println!("cargo:rustc-cfg=northstar_timer_preemption_test");
    }
    if idle_test {
        println!("cargo:rustc-cfg=northstar_idle_task_test");
    }
    if process_lifecycle_test {
        println!("cargo:rustc-cfg=northstar_process_lifecycle_test");
    }
    if user_fault_test {
        println!("cargo:rustc-cfg=northstar_user_fault_test");
    }
    if elf_page_permissions_test {
        println!("cargo:rustc-cfg=northstar_elf_page_permissions_test");
        println!(
            "cargo:rustc-env=NORTHSTAR_ELF_PAGE_PERMISSION_SCENARIO={}",
            elf_page_permission_scenario
                .as_deref()
                .expect("validated scenario")
        );
    }
    if kernel_exception_test {
        println!("cargo:rustc-cfg=northstar_kernel_exception_test");
    }
    if frame_allocator_test {
        println!("cargo:rustc-cfg=northstar_frame_allocator_test");
    }
    if high_frame_test {
        println!("cargo:rustc-cfg=northstar_high_frame_test");
    }
    if demand_paging_test {
        println!("cargo:rustc-cfg=northstar_demand_paging_test");
    }
    if brk_test {
        println!("cargo:rustc-cfg=northstar_brk_test");
    }
    if agent_contract_test {
        println!("cargo:rustc-cfg=northstar_agent_contract_test");
    }
    if agent_contract_lifecycle_test {
        println!("cargo:rustc-cfg=northstar_agent_contract_lifecycle_test");
    }
    if agent_contract_audit_full_test {
        println!("cargo:rustc-cfg=northstar_agent_contract_audit_full_test");
    }
    if agent_contract_audit_integrity_tamper_test {
        println!("cargo:rustc-cfg=northstar_agent_contract_audit_integrity_tamper_test");
    }
    if bios_large_kernel_test {
        println!("cargo:rustc-cfg=northstar_bios_large_kernel_test");
    }
    if let Some(phase) = ata_pio_test.as_deref() {
        println!("cargo:rustc-cfg=northstar_ata_pio_test");
        println!("cargo:rustc-env=NORTHSTAR_ATA_PIO_TEST={phase}");
    }
    if let Some(scenario) = fat16_test.as_deref() {
        println!("cargo:rustc-cfg=northstar_fat16_test");
        println!("cargo:rustc-env=NORTHSTAR_FAT16_TEST_SCENARIO={scenario}");
    }
    if fat16_boot {
        println!("cargo:rustc-cfg=northstar_fat16_boot");
    }
    if fat16_user_abi_test {
        println!("cargo:rustc-cfg=northstar_fat16_user_abi_test");
    }
    if fat16_process_test {
        println!("cargo:rustc-cfg=northstar_fat16_process_test");
    }
    if serial_shell {
        println!("cargo:rustc-cfg=northstar_serial_shell");
    }
    if serial_shell && serial_console {
        println!("cargo:rustc-cfg=northstar_serial_console");
    }
    println!(
        "cargo:rustc-env=NORTHSTAR_PROCESS_CHILD_ELF={}",
        child_elf.display()
    );
    println!("cargo:rustc-link-arg={}", boot_object.display());
    println!("cargo:rustc-link-arg={}", user_object.display());
    println!("cargo:rustc-link-arg=-T{}", linker_script.display());
    println!("cargo:rustc-link-arg=-nostdlib");
    println!("cargo:rustc-link-arg=-static");
    println!("cargo:rustc-link-arg=-no-pie");
    println!("cargo:rustc-link-arg=--build-id=none");
    println!("cargo:rustc-link-arg=--gc-sections");
}
