#![no_std]
#![no_main]

use northstar_arch::{aarch64::Virt, boot_banner, Arch};

core::arch::global_asm!(
    ".section .text._start,\"ax\"",
    ".global _start",
    "_start:",
    "mov x1, #0x4800",
    "lsl x1, x1, #16",
    "mov sp, x1",
    "bl {rust_main}",
    "1: wfi",
    "b 1b",
    rust_main = sym rust_main,
);

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    Virt.serial_write(b"Northstar ARM64 panic\r\n");
    Virt.halt()
}

extern "C" fn rust_main() -> ! {
    let arch = Virt;
    boot_banner(&arch, b"ARM64");
    arch.halt()
}
