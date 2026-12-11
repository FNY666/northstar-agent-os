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
    let boot_source = manifest.join("src/boot.S");
    let boot_object = out.join("boot64.o");
    let linker_script = manifest.join("linker.ld");

    let mut assembler = Command::new("as");
    assembler
        .arg("--64")
        .arg(&boot_source)
        .arg("-o")
        .arg(&boot_object);
    run(assembler, "GNU assembler for x86_64 boot entry");

    println!("cargo:rerun-if-changed={}", boot_source.display());
    println!("cargo:rerun-if-changed={}", linker_script.display());
    println!("cargo:rustc-link-arg={}", boot_object.display());
    println!("cargo:rustc-link-arg=-T{}", linker_script.display());
    println!("cargo:rustc-link-arg=-nostdlib");
    println!("cargo:rustc-link-arg=-static");
    println!("cargo:rustc-link-arg=-no-pie");
    println!("cargo:rustc-link-arg=--build-id=none");
    println!("cargo:rustc-link-arg=--gc-sections");
}
