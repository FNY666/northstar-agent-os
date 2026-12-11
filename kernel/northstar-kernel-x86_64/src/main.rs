#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;
use northstar_kernel_core::{Kernel, ROOT_PRINCIPAL_ID};

fn port_out(port: u16, value: u8) {
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags)
        );
    }
}

fn serial_init() {
    port_out(0x3f9, 0x00); // Disable UART interrupts.
    port_out(0x3fb, 0x80); // Enable divisor latch.
    port_out(0x3f8, 0x01); // 115200 baud.
    port_out(0x3f9, 0x00);
    port_out(0x3fb, 0x03); // 8 data bits, no parity, one stop bit.
    port_out(0x3fa, 0xc7); // Enable and clear FIFO.
    port_out(0x3fc, 0x0b); // DTR, RTS and OUT2.
}

fn serial_write_byte(byte: u8) {
    unsafe {
        let mut spins = 0u32;
        while spins < 1_000_000 {
            let status: u8;
            asm!(
                "in al, dx",
                in("dx") 0x3fdu16,
                out("al") status,
                options(nomem, nostack, preserves_flags)
            );
            if status & 0x20 != 0 {
                break;
            }
            spins += 1;
        }
        asm!(
            "out dx, al",
            in("dx") 0x3f8u16,
            in("al") byte,
            options(nomem, nostack, preserves_flags)
        );
    }
}

fn serial_write(text: &[u8]) {
    for &byte in text {
        serial_write_byte(byte);
    }
}

fn exit_qemu(code: u8) -> ! {
    unsafe {
        asm!(
            "out dx, al",
            in("dx") 0xf4u16,
            in("al") code,
            options(nomem, nostack, preserves_flags)
        );
    }
    loop {
        unsafe {
            asm!("cli; hlt", options(nomem, nostack));
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_main() -> ! {
    serial_init();
    let cs: u16;
    unsafe {
        asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack, preserves_flags));
    }

    /* The OS model is initialized in the kernel image, not in the Linux host. */
    let kernel = Kernel::boot();
    let root_principal = ROOT_PRINCIPAL_ID.get();
    let root_task = kernel.root_task_id().get();

    if cs & 0x3 != 0 || root_principal != 1 || root_task != 1 {
        serial_write(b"NORTHSTAR_KERNEL_BOOT_FAIL\r\n");
        exit_qemu(0x11);
    }

    serial_write(b"NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1\r\n");
    exit_qemu(0x10);
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    serial_write(b"NORTHSTAR_KERNEL_PANIC\r\n");
    exit_qemu(0x11);
}
