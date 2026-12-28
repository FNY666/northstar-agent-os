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
pub(crate) fn yield_to_host() -> bool {
    use core::arch::asm;
    unsafe {
        if !core::ptr::addr_of!(READY).read() {
            return false;
        }
        let flags: u64;
        // PUSHFQ uses the stack even though POP restores RSP.
        asm!("pushfq; cli; pop {}", out(reg) flags, options(nomem));
        if flags & (1 << 9) == 0 {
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
}

#[cfg(not(all(target_arch = "x86_64", not(test))))]
pub(crate) fn yield_to_host() -> bool {
    false
}
