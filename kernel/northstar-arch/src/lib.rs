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

    pub const UART_BASE: usize = 0x0900_0000;

    #[derive(Clone, Copy, Debug, Default)]
    pub struct Virt;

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
