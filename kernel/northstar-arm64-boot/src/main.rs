#![no_std]
#![no_main]
#![deny(unsafe_code)]

use core::sync::atomic::{AtomicU32, Ordering};
use northstar_arch::{aarch64::{Virt, TIMER_IRQ, UART_IRQ}, boot_banner, Arch};
use northstar_kernel_core::{
    minimal_capability_closed_loop, minimal_evidence_gate_closed_loop,
};

static TIMER_TICKS: AtomicU32 = AtomicU32::new(0);

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    Virt.serial_write(b"Northstar ARM64 panic\r\n");
    Virt.halt()
}

#[allow(unsafe_code)]
#[no_mangle]
extern "C" fn rust_main() -> ! {
    let arch = Virt;
    boot_banner(&arch, b"ARM64");
    if minimal_capability_closed_loop() && minimal_evidence_gate_closed_loop() {
        arch.serial_write(b"NORTHSTAR_ARM64_CAPABILITY_MINIMAL_OK default_no_authority=1 forged=1 object_bound=1 delegation_subset=1 escalation_denied=1 parent_revoke=1 zero_effect_denials=1 irreversible_closed=1\r\n");
        arch.serial_write(b"NORTHSTAR_ARM64_EVIDENCE_GATE_OK skip=1 replay=1 parameter_tamper=1 chain_tamper=1 state_hash_unchanged=1\r\n");
    } else {
        arch.serial_write(b"NORTHSTAR_ARM64_CAPABILITY_MINIMAL_FAIL\r\n");
        arch.halt();
    }
    arch.serial_write(b"Northstar ARM64 GICv2 timer+uart ready\r\n");
    arch.init_interrupts();
    arch.enable_irq();
    loop {
        arch.wait_for_interrupt();
    }
}

#[allow(unsafe_code)]
#[no_mangle]
extern "C" fn rust_irq() {
    let arch = Virt;
    let interrupt = arch.irq_ack();
    if interrupt == TIMER_IRQ {
        let tick = TIMER_TICKS.fetch_add(1, Ordering::Relaxed) + 1;
        arch.serial_write(b"ARM64 TIMER tick=");
        write_decimal(&arch, tick);
        arch.serial_write(b"\r\n");
        arch.arm_timer();
    } else if interrupt == UART_IRQ && arch.uart_rx_pending() {
        let byte = arch.uart_read_byte();
        arch.serial_write(b"ARM64 UART RX byte=");
        write_hex_byte(&arch, byte);
        arch.serial_write(b"\r\n");
    }
    arch.irq_eoi(interrupt);
}

fn write_decimal(arch: &Virt, mut value: u32) {
    let mut digits = [0u8; 10];
    let mut length = 0;
    if value == 0 { digits[0] = b'0'; length = 1; }
    while value != 0 {
        digits[length] = b'0' + (value % 10) as u8;
        length += 1;
        value /= 10;
    }
    while length != 0 {
        length -= 1;
        arch.serial_write(&digits[length..length + 1]);
    }
}

fn write_hex_byte(arch: &Virt, value: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    arch.serial_write(&HEX[(value >> 4) as usize..(value >> 4) as usize + 1]);
    arch.serial_write(&HEX[(value & 0xf) as usize..(value & 0xf) as usize + 1]);
}
