use std::env;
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

fn main() {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"));
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"));
    let compat_build = env::var("NORTHSTAR_COMPAT_BUILD").ok().as_deref() == Some("1");
    if let Ok(value) = env::var("NORTHSTAR_COMPAT_BUILD") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_COMPAT_BUILD must be 0 or 1");
        }
    }
    let timer_test = env::var("NORTHSTAR_TIMER_PREEMPTION_TEST").ok().as_deref() == Some("1");
    let monotonic_time_test =
        env::var("NORTHSTAR_MONOTONIC_TIME_TEST").ok().as_deref() == Some("1");
    if let Ok(value) = env::var("NORTHSTAR_MONOTONIC_TIME_TEST") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_MONOTONIC_TIME_TEST must be 0 or 1");
        }
    }
    let timer_profile = env::var("NORTHSTAR_TIMER_PREEMPTION_PROFILE")
        .ok()
        .as_deref()
        == Some("1");
    if let Ok(value) = env::var("NORTHSTAR_TIMER_PREEMPTION_PROFILE") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_TIMER_PREEMPTION_PROFILE must be 0 or 1");
        }
    }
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
    let kernel_exception_vector = if kernel_exception_test {
        let vector =
            env::var("NORTHSTAR_KERNEL_EXCEPTION_VECTOR").unwrap_or_else(|_| "6".to_string());
        if !matches!(vector.as_str(), "0" | "3" | "6") {
            panic!("NORTHSTAR_KERNEL_EXCEPTION_VECTOR must be 0, 3, or 6");
        }
        Some(vector)
    } else {
        None
    };
    let kernel_double_fault_test = env::var("NORTHSTAR_KERNEL_DOUBLE_FAULT_TEST")
        .ok()
        .as_deref()
        == Some("1");
    if let Ok(value) = env::var("NORTHSTAR_KERNEL_DOUBLE_FAULT_TEST") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_KERNEL_DOUBLE_FAULT_TEST must be 0 or 1");
        }
    }
    let kernel_nmi_test = env::var("NORTHSTAR_KERNEL_NMI_TEST").ok().as_deref() == Some("1");
    if let Ok(value) = env::var("NORTHSTAR_KERNEL_NMI_TEST") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_KERNEL_NMI_TEST must be 0 or 1");
        }
    }
    let kernel_machine_check_test = env::var("NORTHSTAR_KERNEL_MACHINE_CHECK_TEST")
        .ok()
        .as_deref()
        == Some("1");
    if let Ok(value) = env::var("NORTHSTAR_KERNEL_MACHINE_CHECK_TEST") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_KERNEL_MACHINE_CHECK_TEST must be 0 or 1");
        }
    }
    let kernel_wx_test = env::var("NORTHSTAR_KERNEL_WX_TEST").ok().as_deref() == Some("1");
    let kernel_smep_test = env::var("NORTHSTAR_KERNEL_SMEP_TEST").ok().as_deref() == Some("1");
    let kernel_smap_test = env::var("NORTHSTAR_KERNEL_SMAP_TEST").ok().as_deref() == Some("1");
    let mmap_protection_test =
        env::var("NORTHSTAR_MMAP_PROTECTION_TEST").ok().as_deref() == Some("1");
    if let Ok(value) = env::var("NORTHSTAR_MMAP_PROTECTION_TEST") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_MMAP_PROTECTION_TEST must be 0 or 1");
        }
    }
    let mmap_protection_scenario = if mmap_protection_test {
        let scenario = env::var("NORTHSTAR_MMAP_PROTECTION_SCENARIO")
            .unwrap_or_else(|_| "committed".to_string());
        if !matches!(scenario.as_str(), "committed" | "lazy") {
            panic!("NORTHSTAR_MMAP_PROTECTION_SCENARIO must be committed or lazy");
        }
        Some(scenario)
    } else {
        None
    };
    let kernel_cpu_test = user_fault_test_mode
        || mmap_protection_test
        || kernel_exception_test
        || kernel_double_fault_test
        || kernel_nmi_test
        || kernel_machine_check_test
        || kernel_wx_test
        || kernel_smep_test
        || kernel_smap_test;
    if let Ok(value) = env::var("NORTHSTAR_KERNEL_SMEP_TEST") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_KERNEL_SMEP_TEST must be 0 or 1");
        }
    }
    if let Ok(value) = env::var("NORTHSTAR_KERNEL_SMAP_TEST") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_KERNEL_SMAP_TEST must be 0 or 1");
        }
    }
    let frame_allocator_test =
        env::var("NORTHSTAR_FRAME_ALLOCATOR_TEST").ok().as_deref() == Some("1");
    let high_frame_test = env::var("NORTHSTAR_HIGH_FRAME_TEST").ok().as_deref() == Some("1");
    let demand_paging_test = env::var("NORTHSTAR_DEMAND_PAGING_TEST").ok().as_deref() == Some("1");
    let anonymous_reclaim_test =
        env::var("NORTHSTAR_ANON_RECLAIM_TEST").ok().as_deref() == Some("1");
    let brk_test = env::var("NORTHSTAR_BRK_TEST").ok().as_deref() == Some("1");
    let e1000_test = env::var("NORTHSTAR_E1000_TEST").ok().as_deref() == Some("1");
    if let Ok(value) = env::var("NORTHSTAR_E1000_TEST") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_E1000_TEST must be 0 or 1");
        }
    }
    let e1000_test_scenario = if e1000_test {
        let scenario =
            env::var("NORTHSTAR_E1000_TEST_SCENARIO").unwrap_or_else(|_| "pair".to_string());
        if !matches!(scenario.as_str(), "absent" | "pair" | "link_timeout") {
            panic!("NORTHSTAR_E1000_TEST_SCENARIO must be absent, pair, or link_timeout");
        }
        Some(scenario)
    } else {
        None
    };
    let pci_msi_test = env::var("NORTHSTAR_PCI_MSI_TEST").ok().as_deref() == Some("1");
    if let Ok(value) = env::var("NORTHSTAR_PCI_MSI_TEST") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_PCI_MSI_TEST must be 0 or 1");
        }
    }
    let pci_msi_test_scenario = if pci_msi_test {
        let scenario =
            env::var("NORTHSTAR_PCI_MSI_TEST_SCENARIO").unwrap_or_else(|_| "present".to_string());
        if !matches!(scenario.as_str(), "present" | "absent") {
            panic!("NORTHSTAR_PCI_MSI_TEST_SCENARIO must be present or absent");
        }
        Some(scenario)
    } else {
        None
    };
    let xhci_test_fault =
        env::var("NORTHSTAR_XHCI_TEST_FAULT").unwrap_or_else(|_| "none".to_string());
    if !matches!(
        xhci_test_fault.as_str(),
        "none" | "controller_timeout" | "transfer_timeout"
    ) {
        panic!("NORTHSTAR_XHCI_TEST_FAULT must be none, controller_timeout, or transfer_timeout");
    }
    let bios_large_kernel_test =
        env::var("NORTHSTAR_BIOS_LARGE_KERNEL_TEST").ok().as_deref() == Some("1");
    if let Ok(value) = env::var("NORTHSTAR_BIOS_LARGE_KERNEL_TEST") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_BIOS_LARGE_KERNEL_TEST must be 0 or 1");
        }
    }
    let ata_pio_test = env::var("NORTHSTAR_ATA_PIO_TEST").ok();
    let ioapic_legacy_routes =
        env::var("NORTHSTAR_IOAPIC_LEGACY_ROUTES").ok().as_deref() == Some("1");
    if let Ok(value) = env::var("NORTHSTAR_IOAPIC_LEGACY_ROUTES") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_IOAPIC_LEGACY_ROUTES must be 0 or 1");
        }
    }
    let fat16_test = env::var("NORTHSTAR_FAT16_TEST").ok();
    let fat32_test = env::var("NORTHSTAR_FAT32_TEST").ok().as_deref() == Some("1");
    if let Ok(value) = env::var("NORTHSTAR_FAT32_TEST") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_FAT32_TEST must be 0 or 1");
        }
    }
    let fat16_user_abi_test =
        env::var("NORTHSTAR_FAT16_USER_ABI_TEST").ok().as_deref() == Some("1");
    let fat32_user_abi_test =
        env::var("NORTHSTAR_FAT32_USER_ABI_TEST").ok().as_deref() == Some("1");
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
    if timer_profile
        && (compat_build
            || serial_shell_requested
            || env::var("NORTHSTAR_FAT16_BOOT").ok().as_deref() == Some("1")
            || env::var_os("NORTHSTAR_USER_ELF").is_some())
    {
        panic!("NORTHSTAR_TIMER_PREEMPTION_PROFILE requires the isolated two-task BIOS profile");
    }
    let tcp_user_api_test = env::var("NORTHSTAR_TCP_USER_API_TEST").ok().as_deref() == Some("1");
    let tcp_time_wait_test = env::var("NORTHSTAR_TCP_TIME_WAIT_TEST").ok().as_deref() == Some("1");
    if let Ok(value) = env::var("NORTHSTAR_TCP_USER_API_TEST") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_TCP_USER_API_TEST must be 0 or 1");
        }
    }
    if let Ok(value) = env::var("NORTHSTAR_TCP_TIME_WAIT_TEST") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_TCP_TIME_WAIT_TEST must be 0 or 1");
        }
    }
    if tcp_user_api_test && (compat_build || !serial_shell_requested) {
        panic!("NORTHSTAR_TCP_USER_API_TEST requires the standard FAT16 OS_ROOT shell build");
    }
    let udp_user_api_test = env::var("NORTHSTAR_UDP_USER_API_TEST").ok().as_deref() == Some("1");
    if let Ok(value) = env::var("NORTHSTAR_UDP_USER_API_TEST") {
        if !matches!(value.as_str(), "0" | "1") {
            panic!("NORTHSTAR_UDP_USER_API_TEST must be 0 or 1");
        }
    }
    if udp_user_api_test && (compat_build || !serial_shell_requested || tcp_user_api_test) {
        panic!("NORTHSTAR_UDP_USER_API_TEST requires the standard FAT16 OS_ROOT shell build");
    }
    let runtime_test_build = timer_test
        || timer_profile
        || idle_test
        || process_lifecycle_test
        || user_fault_test_mode
        || elf_page_permissions_test
        || kernel_exception_test
        || kernel_double_fault_test
        || kernel_nmi_test
        || kernel_machine_check_test
        || kernel_wx_test
        || kernel_smep_test
        || kernel_smap_test
        || frame_allocator_test
        || high_frame_test
        || demand_paging_test
        || anonymous_reclaim_test
        || brk_test
        || mmap_protection_test
        || e1000_test
        || pci_msi_test
        || ata_pio_test.is_some()
        || fat16_test.is_some()
        || fat32_test
        || fat16_user_abi_test
        || fat32_user_abi_test
        || fat16_process_test
        || udp_user_api_test;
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
    if xhci_test_fault != "none" && (compat_build || !serial_shell || serial_console) {
        panic!("NORTHSTAR_XHCI_TEST_FAULT requires the default VGA/PS2 shell build");
    }
    if fat16_user_abi_test && fat16_test.is_some() {
        panic!("NORTHSTAR_FAT16_USER_ABI_TEST cannot be combined with NORTHSTAR_FAT16_TEST");
    }
    if fat32_user_abi_test
        && (fat32_test || fat16_user_abi_test || fat16_test.is_some() || fat16_process_test)
    {
        panic!("NORTHSTAR_FAT32_USER_ABI_TEST cannot be combined with another FAT filesystem or process test mode");
    }
    if fat16_process_test && (fat16_test.is_some() || fat16_user_abi_test) {
        panic!("NORTHSTAR_FAT16_PROCESS_TEST cannot be combined with another FAT16 test mode");
    }
    if serial_shell
        && (fat16_test.is_some()
            || fat16_user_abi_test
            || fat32_user_abi_test
            || fat16_process_test)
    {
        panic!("NORTHSTAR_SERIAL_SHELL cannot be combined with another FAT16 test mode");
    }
    let fat16_boot = !compat_build
        && (env::var("NORTHSTAR_FAT16_BOOT").ok().as_deref() == Some("1")
            || fat16_test.is_some()
            || fat16_user_abi_test
            || fat32_user_abi_test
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
            panic!(
                "NORTHSTAR_FAT16_TEST must be valid, bad_volume, invalid_path, missing_file, volume_oob, or no_device"
            );
        }
    }
    if let Some(phase) = ata_pio_test.as_deref() {
        if !matches!(
            phase,
            "write" | "verify" | "multi_write" | "multi_verify" | "no_device" | "device_error"
        ) {
            panic!("NORTHSTAR_ATA_PIO_TEST must be write, verify, multi_write, multi_verify, no_device, or device_error");
        }
    }
    if high_frame_test && !process_lifecycle_test {
        panic!("the high-frame test requires the process-lifecycle child ELF");
    }
    if [
        timer_test,
        timer_profile,
        idle_test,
        process_lifecycle_test,
        user_fault_test_mode,
        elf_page_permissions_test,
        kernel_exception_test,
        kernel_double_fault_test,
        kernel_nmi_test,
        kernel_machine_check_test,
        kernel_wx_test,
        kernel_smep_test,
        kernel_smap_test,
        frame_allocator_test,
        demand_paging_test,
        anonymous_reclaim_test,
        brk_test,
        mmap_protection_test,
        e1000_test,
        pci_msi_test,
        ata_pio_test.is_some(),
        fat32_test,
        fat32_user_abi_test,
        fat16_boot && !fat32_user_abi_test,
    ]
    .into_iter()
    .filter(|enabled| *enabled)
    .count()
        > 1
    {
        panic!("kernel runtime test builds are mutually exclusive");
    }
    let boot_source = manifest.join("src/boot.S");
    let user_source = manifest.join(if tcp_user_api_test {
        "src/user_tasks_tcp_api.S"
    } else if fat32_user_abi_test {
        "src/user_tasks_fat32_abi.S"
    } else if fat16_user_abi_test {
        "src/user_tasks_fat16_abi.S"
    } else if fat16_process_test {
        "src/user_tasks_fat16_process.S"
    } else if process_lifecycle_test {
        "src/user_tasks_process.S"
    } else if user_fault_test {
        "src/user_tasks_fault.S"
    } else if elf_page_permissions_test {
        "src/user_tasks_permissions.S"
    } else if timer_test || timer_profile {
        "src/user_tasks_timer.S"
    } else if brk_test {
        "src/user_tasks_brk.S"
    } else if mmap_protection_test {
        "src/user_tasks_mmap_protection.S"
    } else if anonymous_reclaim_test {
        "src/user_tasks_anonymous_reclaim.S"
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

    let mut assembler = Command::new("as");
    assembler
        .arg("--64")
        .arg(&boot_source)
        .arg("-o")
        .arg(&boot_object);
    run(assembler, "GNU assembler for x86_64 boot entry");

    let mut user_assembler = Command::new("as");
    user_assembler
        .arg("--64")
        .arg(&user_source)
        .arg("-o")
        .arg(&user_object);
    run(user_assembler, "GNU assembler for CPL3 user task images");

    let mut child_assembler = Command::new("as");
    child_assembler
        .arg("--64")
        .arg(&child_source)
        .arg("-o")
        .arg(&child_object);
    run(
        child_assembler,
        "GNU assembler for the preloaded process child ELF",
    );

    let mut child_linker = Command::new("ld");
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
    println!("cargo:rerun-if-changed={}", user_source.display());
    println!("cargo:rerun-if-changed={}", child_source.display());
    println!("cargo:rerun-if-changed={}", linker_script.display());
    println!("cargo:rerun-if-changed={}", user_linker_script.display());
    println!("cargo:rerun-if-env-changed=NORTHSTAR_MONOTONIC_TIME_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_TIMER_PREEMPTION_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_TIMER_PREEMPTION_PROFILE");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_IDLE_TASK_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_PROCESS_LIFECYCLE_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_USER_FAULT_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_ELF_PAGE_PERMISSIONS_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_ELF_PAGE_PERMISSION_SCENARIO");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_KERNEL_EXCEPTION_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_KERNEL_EXCEPTION_VECTOR");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_KERNEL_DOUBLE_FAULT_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_KERNEL_NMI_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_KERNEL_MACHINE_CHECK_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_KERNEL_WX_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_KERNEL_SMEP_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_KERNEL_SMAP_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_FRAME_ALLOCATOR_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_HIGH_FRAME_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_DEMAND_PAGING_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_ANON_RECLAIM_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_BRK_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_MMAP_PROTECTION_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_MMAP_PROTECTION_SCENARIO");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_E1000_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_E1000_TEST_SCENARIO");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_PCI_MSI_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_PCI_MSI_TEST_SCENARIO");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_XHCI_TEST_FAULT");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_BIOS_LARGE_KERNEL_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_ATA_PIO_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_IOAPIC_LEGACY_ROUTES");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_FAT16_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_FAT32_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_FAT16_USER_ABI_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_FAT32_USER_ABI_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_FAT16_PROCESS_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_SERIAL_SHELL_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_SERIAL_SHELL");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_SERIAL_CONSOLE");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_TCP_USER_API_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_TCP_TIME_WAIT_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_UDP_USER_API_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_FAT16_BOOT");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_COMPAT_BUILD");
    println!("cargo:rustc-check-cfg=cfg(northstar_monotonic_time_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_timer_preemption_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_timer_preemption_profile)");
    println!("cargo:rustc-check-cfg=cfg(northstar_idle_task_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_process_lifecycle_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_user_fault_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_elf_page_permissions_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_kernel_exception_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_kernel_double_fault_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_kernel_nmi_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_kernel_machine_check_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_kernel_wx_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_kernel_smep_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_kernel_smap_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_kernel_cpu_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_frame_allocator_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_high_frame_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_demand_paging_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_anon_reclaim_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_brk_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_mmap_protection_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_e1000_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_pci_msi_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_xhci_test_fault)");
    println!("cargo:rustc-check-cfg=cfg(northstar_bios_large_kernel_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_ata_pio_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_ioapic_legacy_routes)");
    println!("cargo:rustc-check-cfg=cfg(northstar_fat16_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_fat32_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_fat16_user_abi_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_fat32_user_abi_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_fat16_process_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_serial_shell)");
    println!("cargo:rustc-check-cfg=cfg(northstar_serial_console)");
    println!("cargo:rustc-check-cfg=cfg(northstar_tcp_user_api_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_tcp_time_wait_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_udp_user_api_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_fat16_boot)");
    if monotonic_time_test {
        println!("cargo:rustc-cfg=northstar_monotonic_time_test");
    }
    if timer_test {
        println!("cargo:rustc-cfg=northstar_timer_preemption_test");
    }
    if timer_profile {
        println!("cargo:rustc-cfg=northstar_timer_preemption_profile");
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
        println!(
            "cargo:rustc-env=NORTHSTAR_KERNEL_EXCEPTION_VECTOR={}",
            kernel_exception_vector
                .as_deref()
                .expect("validated CPL0 exception vector")
        );
    }
    if kernel_double_fault_test {
        println!("cargo:rustc-cfg=northstar_kernel_double_fault_test");
    }
    if kernel_nmi_test {
        println!("cargo:rustc-cfg=northstar_kernel_nmi_test");
    }
    if kernel_machine_check_test {
        println!("cargo:rustc-cfg=northstar_kernel_machine_check_test");
    }
    if kernel_wx_test {
        println!("cargo:rustc-cfg=northstar_kernel_wx_test");
    }
    if kernel_smep_test {
        println!("cargo:rustc-cfg=northstar_kernel_smep_test");
    }
    if kernel_smap_test {
        println!("cargo:rustc-cfg=northstar_kernel_smap_test");
    }
    if kernel_cpu_test {
        println!("cargo:rustc-cfg=northstar_kernel_cpu_test");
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
    if anonymous_reclaim_test {
        println!("cargo:rustc-cfg=northstar_anon_reclaim_test");
    }
    if brk_test {
        println!("cargo:rustc-cfg=northstar_brk_test");
    }
    if mmap_protection_test {
        println!("cargo:rustc-cfg=northstar_mmap_protection_test");
        println!(
            "cargo:rustc-env=NORTHSTAR_MMAP_PROTECTION_SCENARIO={}",
            mmap_protection_scenario
                .as_deref()
                .expect("validated mmap protection scenario")
        );
    }
    if e1000_test {
        println!("cargo:rustc-cfg=northstar_e1000_test");
        println!(
            "cargo:rustc-env=NORTHSTAR_E1000_TEST_SCENARIO={}",
            e1000_test_scenario
                .as_deref()
                .expect("validated e1000 test scenario")
        );
    }
    if pci_msi_test {
        println!("cargo:rustc-cfg=northstar_pci_msi_test");
        println!(
            "cargo:rustc-env=NORTHSTAR_PCI_MSI_TEST_SCENARIO={}",
            pci_msi_test_scenario
                .as_deref()
                .expect("validated PCI MSI test scenario")
        );
    }
    if xhci_test_fault != "none" {
        println!("cargo:rustc-cfg=northstar_xhci_test_fault");
        println!("cargo:rustc-env=NORTHSTAR_XHCI_TEST_FAULT={xhci_test_fault}");
    }
    if bios_large_kernel_test {
        println!("cargo:rustc-cfg=northstar_bios_large_kernel_test");
    }
    if let Some(phase) = ata_pio_test.as_deref() {
        println!("cargo:rustc-cfg=northstar_ata_pio_test");
        println!("cargo:rustc-env=NORTHSTAR_ATA_PIO_TEST={phase}");
    }
    if ioapic_legacy_routes {
        println!("cargo:rustc-cfg=northstar_ioapic_legacy_routes");
    }
    if let Some(scenario) = fat16_test.as_deref() {
        println!("cargo:rustc-cfg=northstar_fat16_test");
        println!("cargo:rustc-env=NORTHSTAR_FAT16_TEST_SCENARIO={scenario}");
    }
    if fat32_test {
        println!("cargo:rustc-cfg=northstar_fat32_test");
    }
    if fat16_boot {
        println!("cargo:rustc-cfg=northstar_fat16_boot");
    }
    if fat16_user_abi_test {
        println!("cargo:rustc-cfg=northstar_fat16_user_abi_test");
    }
    if fat32_user_abi_test {
        println!("cargo:rustc-cfg=northstar_fat32_user_abi_test");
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
    if tcp_user_api_test {
        println!("cargo:rustc-cfg=northstar_tcp_user_api_test");
    }
    if tcp_time_wait_test {
        println!("cargo:rustc-cfg=northstar_tcp_time_wait_test");
    }
    if udp_user_api_test {
        println!("cargo:rustc-cfg=northstar_udp_user_api_test");
    }
    println!(
        "cargo:rustc-env=NORTHSTAR_PROCESS_CHILD_ELF={}",
        child_elf.display()
    );
    println!("cargo:rustc-link-arg={}", boot_object.display());
    println!("cargo:rustc-link-arg={}", user_object.display());
    println!("cargo:rustc-link-arg=-T{}", linker_script.display());
    println!(
        "cargo:rustc-link-arg=--defsym=__northstar_bios_user_elf_staged={}",
        if fat16_boot || e1000_test || pci_msi_test {
            0
        } else {
            1
        }
    );
    println!("cargo:rustc-link-arg=-nostdlib");
    println!("cargo:rustc-link-arg=-static");
    println!("cargo:rustc-link-arg=-no-pie");
    println!("cargo:rustc-link-arg=--build-id=none");
    println!("cargo:rustc-link-arg=--gc-sections");
}
