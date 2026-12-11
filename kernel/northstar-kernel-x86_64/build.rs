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
    let timer_test = env::var("NORTHSTAR_TIMER_PREEMPTION_TEST").ok().as_deref() == Some("1");
    let idle_test = env::var("NORTHSTAR_IDLE_TASK_TEST").ok().as_deref() == Some("1");
    if timer_test && idle_test {
        panic!("timer-preemption and idle-task test builds are mutually exclusive");
    }
    let boot_source = manifest.join("src/boot.S");
    let user_source = manifest.join(if timer_test {
        "src/user_tasks_timer.S"
    } else {
        "src/user_tasks.S"
    });
    let boot_object = out.join("boot64.o");
    let user_object = out.join("user_tasks.o");
    let linker_script = manifest.join("linker.ld");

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

    println!("cargo:rerun-if-changed={}", boot_source.display());
    println!("cargo:rerun-if-changed={}", user_source.display());
    println!("cargo:rerun-if-changed={}", linker_script.display());
    println!("cargo:rerun-if-env-changed=NORTHSTAR_TIMER_PREEMPTION_TEST");
    println!("cargo:rerun-if-env-changed=NORTHSTAR_IDLE_TASK_TEST");
    println!("cargo:rustc-check-cfg=cfg(northstar_timer_preemption_test)");
    println!("cargo:rustc-check-cfg=cfg(northstar_idle_task_test)");
    if timer_test {
        println!("cargo:rustc-cfg=northstar_timer_preemption_test");
    }
    if idle_test {
        println!("cargo:rustc-cfg=northstar_idle_task_test");
    }
    println!("cargo:rustc-link-arg={}", boot_object.display());
    println!("cargo:rustc-link-arg={}", user_object.display());
    println!("cargo:rustc-link-arg=-T{}", linker_script.display());
    println!("cargo:rustc-link-arg=-nostdlib");
    println!("cargo:rustc-link-arg=-static");
    println!("cargo:rustc-link-arg=-no-pie");
    println!("cargo:rustc-link-arg=--build-id=none");
    println!("cargo:rustc-link-arg=--gc-sections");
}
