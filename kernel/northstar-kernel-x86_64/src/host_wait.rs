//! Allow the QEMU TCG host loop to run asynchronous block callbacks.
//! Only the primary-PIC timer is temporarily enabled. Its handler must not
//! reschedule while a filesystem/ATA command holds kernel-side locks.

static mut READY: bool = false;
static mut ACTIVE: bool = false;

pub(crate) fn initialize() {
    // Called after IDT, TSS and PIC setup, with IF clear on this CPU.
    unsafe { core::ptr::addr_of_mut!(READY).write(true) };
}

#[cfg(test)]
pub(crate) fn set_test_activity(active: bool) {
    unsafe { core::ptr::addr_of_mut!(ACTIVE).write(active) };
}

pub(crate) fn suppress_timer_reschedule() -> bool {
    unsafe {
        core::ptr::addr_of!(READY).read() && core::ptr::addr_of!(ACTIVE).read()
    }
}

#[cfg(all(target_arch = "x86_64", not(test)))]
unsafe fn yield_to_host_inner(require_interrupts_enabled: bool) -> bool {
    use core::arch::asm;
    if !core::ptr::addr_of!(READY).read() {
        return false;
    }
    let flags: u64;
    // PUSHFQ uses the stack even though POP restores RSP.
    asm!("pushfq; cli; pop {}", out(reg) flags, options(nomem));
    if require_interrupts_enabled && flags & (1 << 9) == 0 {
        return false;
    }
    let master: u8;
    let slave: u8;
    asm!("in al, dx", in("dx") 0x21u16, out("al") master, options(nomem, nostack, preserves_flags));
    asm!("in al, dx", in("dx") 0xa1u16, out("al") slave, options(nomem, nostack, preserves_flags));
    core::ptr::addr_of_mut!(ACTIVE).write(true);
    asm!("out dx, al", in("dx") 0x21u16, in("al") master & !1u8, options(nomem, nostack, preserves_flags));
    asm!("out dx, al", in("dx") 0xa1u16, in("al") slave, options(nomem, nostack, preserves_flags));
    // STI inhibits interrupts through the next instruction. HLT cannot
    // indefinitely wait if an IRQ is already pending. PIT IRQ0 wakes this.
    asm!("sti; hlt; cli", options(nomem, nostack));
    core::ptr::addr_of_mut!(ACTIVE).write(false);
    asm!("out dx, al", in("dx") 0x21u16, in("al") master, options(nomem, nostack, preserves_flags));
    asm!("out dx, al", in("dx") 0xa1u16, in("al") slave, options(nomem, nostack, preserves_flags));
    true
}

#[cfg(all(target_arch = "x86_64", not(test)))]
#[allow(dead_code)]
pub(crate) fn yield_to_host() -> bool {
    unsafe { yield_to_host_inner(true) }
}

/// Temporarily admits IRQ0 even when the caller entered with IF cleared.
/// ATA holds its command lock with interrupts masked; the PIT handler is
/// explicitly prevented from rescheduling while ACTIVE is set.
#[cfg(all(target_arch = "x86_64", not(test)))]
pub(crate) fn yield_to_host_masked() -> bool {
    unsafe { yield_to_host_inner(false) }
}

#[cfg(not(all(target_arch = "x86_64", not(test))))]
pub(crate) fn yield_to_host() -> bool {
    false
}

#[cfg(not(all(target_arch = "x86_64", not(test))))]
pub(crate) fn yield_to_host_masked() -> bool {
    false
}
