//! Monotonic x86 TSC sampling for ATA waits with interrupts masked.
//!
//! QEMU TCG runs this guest without icount. The TSC is a guest-cycle budget,
//! not a physical-host wall-clock deadline. The 8-million-cycle budget and the
//! separate status-poll cap bound each wait. Hardware IRQ completion is not
//! assumed. Software survives a full 64-bit TSC rollover.

pub(crate) fn elapsed_ticks(start: u64, now: u64) -> u64 {
    now.wrapping_sub(start)
}

#[cfg(target_arch = "x86_64")]
pub(crate) struct GuestClock {
    start: u64,
}

#[cfg(target_arch = "x86_64")]
impl GuestClock {
    /// Called only by the ATA command guard with IF cleared.
    pub(crate) fn new() -> Self {
        Self { start: read_tsc() }
    }

    pub(crate) fn elapsed(&self) -> usize {
        usize::try_from(elapsed_ticks(self.start, read_tsc())).unwrap_or(usize::MAX)
    }
}

#[cfg(target_arch = "x86_64")]
fn read_tsc() -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        core::arch::asm!("rdtsc", out("eax") low, out("edx") high, options(nomem, nostack));
    }
    (u64::from(high) << 32) | u64::from(low)
}
