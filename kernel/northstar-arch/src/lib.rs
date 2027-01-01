#![no_std]
#![allow(unsafe_code)]

/// Minimal hardware boundary shared by all Northstar kernel architecture ports.
///
/// Core policy code receives this interface; it does not know whether the
/// machine is x86_64 or AArch64. The page-table method is deliberately only a
/// root-token boundary in this first slice; mapping policy remains shared and
/// will be wired in later slices.
pub trait Arch {
    fn serial_write(&self, bytes: &[u8]);
    fn halt(&self) -> !;
    fn page_table_root(&self) -> u64;
}

/// Common boot message path used by both architecture implementations.
pub fn boot_banner<A: Arch>(arch: &A, name: &[u8]) {
    arch.serial_write(b"Northstar ");
    arch.serial_write(name);
    arch.serial_write(b" boot OK\r\n");
}

#[cfg(target_arch = "aarch64")]
pub mod aarch64 {
    use super::Arch;

    #[cfg(not(test))]
    core::arch::global_asm!(
        ".section .text.exceptions,\"ax\"",
        ".balign 2048",
        ".global vectors",
        "vectors:",
        ".rept 160",
        "b vector_default",
        ".endr",
        "b vector_irq",
        ".rept 351",
        "b vector_default",
        ".endr",
        "vector_default:",
        "eret",
        "vector_irq:",
        "sub sp, sp, #64",
        "stp x0, x1, [sp, #0]",
        "stp x2, x3, [sp, #16]",
        "stp x29, x30, [sp, #32]",
        "bl rust_irq",
        "ldp x29, x30, [sp, #32]",
        "ldp x2, x3, [sp, #16]",
        "ldp x0, x1, [sp, #0]",
        "add sp, sp, #64",
        "eret",
        ".section .text._start,\"ax\"",
        ".global _start",
        "_start:",
        "mov x1, #0x4800",
        "lsl x1, x1, #16",
        "mov sp, x1",
        "adr x0, vectors",
        "msr vbar_el1, x0",
        "bl rust_main",
        "1: wfi",
        "b 1b",
    );

    pub const UART_BASE: usize = 0x0900_0000;
    pub const GICD_BASE: usize = 0x0800_0000;
    pub const GICC_BASE: usize = 0x0801_0000;
    pub const TIMER_IRQ: u32 = 30;
    pub const UART_IRQ: u32 = 33;
    const UART_DR: usize = UART_BASE;
    const UART_IBRD: usize = UART_BASE + 0x24;
    const UART_FBRD: usize = UART_BASE + 0x28;
    const UART_LCRH: usize = UART_BASE + 0x2c;
    const UART_CR: usize = UART_BASE + 0x30;
    const UART_IMSC: usize = UART_BASE + 0x38;
    const UART_MIS: usize = UART_BASE + 0x40;
    const GICD_ISENABLER: usize = GICD_BASE + 0x100;
    const GICC_PMR: usize = GICC_BASE + 0x04;
    const GICC_IAR: usize = GICC_BASE + 0x0c;
    const GICC_EOIR: usize = GICC_BASE + 0x10;

    #[inline(always)]
    unsafe fn write32(address: usize, value: u32) {
        core::ptr::write_volatile(address as *mut u32, value);
    }

    #[inline(always)]
    unsafe fn read32(address: usize) -> u32 {
        core::ptr::read_volatile(address as *const u32)
    }

    #[derive(Clone, Copy, Debug, Default)]
    pub struct Virt;

    impl Virt {
        pub fn init_interrupts(&self) {
            unsafe {
                write32(GICD_BASE, 1);
                write32(GICD_ISENABLER, 1 << TIMER_IRQ);
                write32(GICD_ISENABLER + 4, 1 << (UART_IRQ - 32));
                write32(GICC_PMR, 0xff);
                write32(GICC_BASE, 1);
                write32(UART_CR, 0);
                write32(UART_IBRD, 13);
                write32(UART_FBRD, 1);
                write32(UART_LCRH, 0x70);
                write32(UART_IMSC, 1 << 4);
                write32(UART_CR, 0x301);
            }
            self.arm_timer();
        }

        pub fn arm_timer(&self) {
            let frequency: u64;
            unsafe {
                core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frequency, options(nomem, nostack, preserves_flags));
                core::arch::asm!("msr cntp_tval_el0, {}", in(reg) (frequency / 10), options(nomem, nostack, preserves_flags));
                core::arch::asm!("msr cntp_ctl_el0, {}", in(reg) 1u64, options(nomem, nostack, preserves_flags));
            }
        }

        pub fn irq_ack(&self) -> u32 {
            unsafe { read32(GICC_IAR) & 0x3ff }
        }

        pub fn irq_eoi(&self, interrupt: u32) {
            unsafe { write32(GICC_EOIR, interrupt) }
        }

        pub fn uart_rx_pending(&self) -> bool {
            unsafe { read32(UART_MIS) & (1 << 4) != 0 }
        }

        pub fn uart_read_byte(&self) -> u8 {
            unsafe { read32(UART_DR) as u8 }
        }

        pub fn enable_irq(&self) {
            unsafe { core::arch::asm!("msr daifclr, #2", options(nomem, nostack, preserves_flags)) }
        }

        pub fn wait_for_interrupt(&self) {
            unsafe { core::arch::asm!("wfi", options(nomem, nostack, preserves_flags)) }
        }
    }

    impl Arch for Virt {
        fn serial_write(&self, bytes: &[u8]) {
            for &byte in bytes {
                unsafe { core::ptr::write_volatile(UART_BASE as *mut u8, byte) };
            }
        }

        fn halt(&self) -> ! {
            loop {
                unsafe { core::arch::asm!("wfi", options(nomem, nostack, preserves_flags)) };
            }
        }

        fn page_table_root(&self) -> u64 {
            let root: u64;
            unsafe { core::arch::asm!("mrs {}, ttbr0_el1", out(reg) root, options(nomem, nostack, preserves_flags)) };
            root
        }
    }
}

#[cfg(target_arch = "x86_64")]
pub mod x86_64 {
    use super::Arch;

    pub const COM1: u16 = 0x3f8;

    #[derive(Clone, Copy, Debug, Default)]
    pub struct Pc;

    impl Arch for Pc {
        fn serial_write(&self, bytes: &[u8]) {
            for &byte in bytes {
                unsafe {
                    let mut status: u8;
                    core::arch::asm!("in al, dx", in("dx") COM1 + 5, out("al") status, options(nomem, nostack, preserves_flags));
                    while (status & 0x20) == 0 {
                        core::hint::spin_loop();
                        core::arch::asm!("in al, dx", in("dx") COM1 + 5, out("al") status, options(nomem, nostack, preserves_flags));
                    }
                    core::arch::asm!("out dx, al", in("dx") COM1, in("al") byte, options(nomem, nostack, preserves_flags));
                }
            }
        }

        fn halt(&self) -> ! {
            loop {
                unsafe { core::arch::asm!("cli; hlt", options(nomem, nostack, preserves_flags)) };
            }
        }

        fn page_table_root(&self) -> u64 {
            let root: u64;
            unsafe { core::arch::asm!("mov {}, cr3", out(reg) root, options(nomem, nostack, preserves_flags)) };
            root
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{boot_banner, Arch};

    struct Recorder;

    impl Arch for Recorder {
        fn serial_write(&self, _bytes: &[u8]) {}
        fn halt(&self) -> ! { panic!("not used") }
        fn page_table_root(&self) -> u64 { 0 }
    }

    #[test]
    fn shared_boot_banner_compiles_through_arch_boundary() {
        boot_banner(&Recorder, b"test");
    }
}
