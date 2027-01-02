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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AtaRegister {
    Data,
    Error,
    SectorCount,
    LbaLow,
    LbaMid,
    LbaHigh,
    DriveHead,
    StatusCommand,
    AltStatusControl,
}

impl AtaRegister {
    pub const fn from_port(port: u16) -> Option<Self> {
        match port {
            0x1f0 => Some(Self::Data),
            0x1f1 => Some(Self::Error),
            0x1f2 => Some(Self::SectorCount),
            0x1f3 => Some(Self::LbaLow),
            0x1f4 => Some(Self::LbaMid),
            0x1f5 => Some(Self::LbaHigh),
            0x1f6 => Some(Self::DriveHead),
            0x1f7 => Some(Self::StatusCommand),
            0x3f6 => Some(Self::AltStatusControl),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum X86IoPort {
    Ps2Data,
    Ps2StatusCommand,
    PicMasterCommand,
    PicMasterData,
    PicSlaveCommand,
    PicSlaveData,
    PitChannel0,
    PitCommand,
    SerialData,
    SerialInterruptEnable,
    SerialInterruptIdentFifo,
    SerialLineControl,
    SerialModemControl,
    SerialLineStatus,
    VgaCursorIndex,
    VgaCursorData,
    DebugExit,
}

impl X86IoPort {
    pub const fn from_port(port: u16) -> Option<Self> {
        match port {
            0x60 => Some(Self::Ps2Data),
            0x64 => Some(Self::Ps2StatusCommand),
            0x20 => Some(Self::PicMasterCommand),
            0x21 => Some(Self::PicMasterData),
            0xa0 => Some(Self::PicSlaveCommand),
            0xa1 => Some(Self::PicSlaveData),
            0x40 => Some(Self::PitChannel0),
            0x43 => Some(Self::PitCommand),
            0x3f8 => Some(Self::SerialData),
            0x3f9 => Some(Self::SerialInterruptEnable),
            0x3fa => Some(Self::SerialInterruptIdentFifo),
            0x3fb => Some(Self::SerialLineControl),
            0x3fc => Some(Self::SerialModemControl),
            0x3fd => Some(Self::SerialLineStatus),
            0x3d4 => Some(Self::VgaCursorIndex),
            0x3d5 => Some(Self::VgaCursorData),
            0xf4 => Some(Self::DebugExit),
            _ => None,
        }
    }
}

pub const fn vga_cell_offset(row: usize, column: usize) -> Option<usize> {
    if row < 25 && column < 80 {
        Some(row * 80 + column)
    } else {
        None
    }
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
    use core::mem::size_of;
    use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicUsize, Ordering};

    use super::{Arch, AtaRegister, X86IoPort};

    pub const COM1: u16 = 0x3f8;
    const VGA_TEXT_BASE: usize = 0xb8000;
    const VGA_ROWS: usize = 25;
    const VGA_COLUMNS: usize = 80;
    static VGA_ROW: AtomicUsize = AtomicUsize::new(0);
    static VGA_COLUMN: AtomicUsize = AtomicUsize::new(0);
    const MAX_TASK_SLOTS: usize = 3;
    const FPU_STATE_BYTES: usize = 512;
    #[repr(C, align(16))]
    pub struct FpuStateStorage([u8; MAX_TASK_SLOTS * FPU_STATE_BYTES]);
    #[repr(C, align(16))]
    pub struct IdleFpuStateStorage([u8; FPU_STATE_BYTES]);
    #[unsafe(no_mangle)]
    pub static CURRENT_TASK_INDEX: AtomicUsize = AtomicUsize::new(0);
    #[unsafe(no_mangle)]
    pub static CURRENT_TASK_ID: AtomicU32 = AtomicU32::new(1);
    #[unsafe(no_mangle)]
    pub static IDLE_CONTEXT_ACTIVE: AtomicBool = AtomicBool::new(false);
    #[unsafe(no_mangle)]
    pub static mut USER_FPU_STATES: FpuStateStorage =
        FpuStateStorage([0; MAX_TASK_SLOTS * FPU_STATE_BYTES]);
    #[unsafe(no_mangle)]
    pub static mut IDLE_FPU_STATE: IdleFpuStateStorage = IdleFpuStateStorage([0; FPU_STATE_BYTES]);

    const KERNEL_CODE_SELECTOR: u16 = 0x18;
    const TSS_SELECTOR: u16 = 0x30;
    const IDT_SYSCALL_VECTOR: usize = 128;
    const USER_PAGE_BASE: u64 = 0x4000_0000;
    const USER_PAGE_WINDOW_SIZE: u64 = 0x20_0000;
    const PAGE_SIZE: u64 = 4096;
    const FRAME_POOL_START: u64 = 0x0010_0000;
    const FRAME_POOL_END: u64 = 0x4000_0000;

    #[repr(C, packed)]
    #[derive(Clone, Copy)]
    struct IdtEntry {
        offset_low: u16,
        selector: u16,
        ist: u8,
        attributes: u8,
        offset_middle: u16,
        offset_high: u32,
        reserved: u32,
    }

    #[repr(C, packed)]
    struct IdtRegister {
        limit: u16,
        base: u64,
    }

    static mut IDT: [IdtEntry; 256] = [IdtEntry {
        offset_low: 0,
        selector: 0,
        ist: 0,
        attributes: 0,
        offset_middle: 0,
        offset_high: 0,
        reserved: 0,
    }; 256];
    static TSS_BYTES: [AtomicU8; 104] = [const { AtomicU8::new(0) }; 104];

    extern "C" {
        static isr_stub_table: [u64; 256];
        static gdt_tss_low: u64;
        static gdt_tss_high: u64;
        static mut __pd: [u64; 512];
    }

    pub const fn tss_stack_top_valid(stack_top: u64) -> bool {
        stack_top != 0 && stack_top & 0xf == 0
    }

    pub const fn task_slot_index_valid(index: usize) -> bool {
        index < MAX_TASK_SLOTS
    }

    pub fn current_task_index() -> usize {
        CURRENT_TASK_INDEX.load(Ordering::Relaxed)
    }

    pub fn set_current_task_index(index: usize) -> bool {
        if !task_slot_index_valid(index) {
            return false;
        }
        CURRENT_TASK_INDEX.store(index, Ordering::Relaxed);
        true
    }

    pub fn current_task_id() -> u32 {
        CURRENT_TASK_ID.load(Ordering::Relaxed)
    }

    pub fn set_current_task_id(task_id: u32) -> bool {
        if task_id == 0 {
            return false;
        }
        CURRENT_TASK_ID.store(task_id, Ordering::Relaxed);
        true
    }

    pub fn idle_context_active() -> bool {
        IDLE_CONTEXT_ACTIVE.load(Ordering::Relaxed)
    }

    pub fn set_idle_context_active(active: bool) {
        IDLE_CONTEXT_ACTIVE.store(active, Ordering::Relaxed);
    }

    pub fn clear_fpu_state(slot: usize) -> bool {
        if !task_slot_index_valid(slot) {
            return false;
        }
        update_fpu_state(slot, None);
        true
    }

    pub fn copy_fpu_state(source: usize, destination: usize) -> bool {
        if !task_slot_index_valid(source) || !task_slot_index_valid(destination) {
            return false;
        }
        if source == destination {
            return true;
        }
        update_fpu_state(destination, Some(source));
        true
    }

    fn update_fpu_state(destination: usize, source: Option<usize>) {
        // SAFETY: callers validate every slot against the fixed three-slot
        // table; each operation covers exactly one 512-byte save area, and a
        // copy is only requested for distinct slots.
        unsafe {
            let destination_ptr = core::ptr::addr_of_mut!(USER_FPU_STATES)
                    .cast::<u8>()
                    .add(destination * FPU_STATE_BYTES);
            match source {
                Some(source) => core::ptr::copy_nonoverlapping(
                    core::ptr::addr_of!(USER_FPU_STATES)
                        .cast::<u8>()
                        .add(source * FPU_STATE_BYTES),
                    destination_ptr,
                    FPU_STATE_BYTES,
                ),
                None => core::ptr::write_bytes(destination_ptr, 0, FPU_STATE_BYTES),
            }
        }
    }

    pub fn set_tss_rsp0(stack_top: u64) -> bool {
        if !tss_stack_top_valid(stack_top) {
            return false;
        }
        for (offset, byte) in stack_top.to_ne_bytes().into_iter().enumerate() {
            TSS_BYTES[4 + offset].store(byte, Ordering::Relaxed);
        }
        true
    }

    pub fn install_tss_and_idt(kernel_stack_top: u64) -> bool {
        if !tss_stack_top_valid(kernel_stack_top) {
            return false;
        }
        // SAFETY: This routine owns the fixed 104-byte TSS and 256-entry IDT
        // storage above. The only external data is the linker-provided ISR
        // table and fixed GDT descriptor slots; no caller-supplied address is
        // dereferenced. The stack top is validated and descriptor offsets are
        // generated exclusively from those fixed objects.
        unsafe {
            for byte in &TSS_BYTES {
                byte.store(0, Ordering::Relaxed);
            }
            set_tss_rsp0(kernel_stack_top);
            TSS_BYTES[102].store(104u8, Ordering::Relaxed);
            TSS_BYTES[103].store(0, Ordering::Relaxed);
            let base = TSS_BYTES.as_ptr() as u64;
            let limit = (size_of::<[u8; 104]>() - 1) as u64;
            let low = (limit & 0xffff)
                | ((base & 0xffff) << 16)
                | (((base >> 16) & 0xff) << 32)
                | (0x89u64 << 40)
                | (((limit >> 16) & 0xf) << 48)
                | (((base >> 24) & 0xff) << 56);
            core::ptr::addr_of!(gdt_tss_low).cast_mut().write_unaligned(low);
            core::ptr::addr_of!(gdt_tss_high)
                .cast_mut()
                .write_unaligned(base >> 32);
            core::arch::asm!("ltr {0:x}", in(reg) TSS_SELECTOR, options(nomem, nostack, preserves_flags));

            let idt_ptr = core::ptr::addr_of_mut!(IDT).cast::<IdtEntry>();
            let stubs = core::ptr::addr_of!(isr_stub_table).cast::<u64>();
            for vector in 0..256usize {
                let handler = stubs.add(vector).read();
                idt_ptr.add(vector).write(IdtEntry {
                    offset_low: handler as u16,
                    selector: KERNEL_CODE_SELECTOR,
                    ist: 0,
                    attributes: if vector == IDT_SYSCALL_VECTOR { 0xee } else { 0x8e },
                    offset_middle: (handler >> 16) as u16,
                    offset_high: (handler >> 32) as u32,
                    reserved: 0,
                });
            }
            let idtr = IdtRegister {
                limit: (size_of::<IdtEntry>() * 256 - 1) as u16,
                base: idt_ptr as u64,
            };
            core::arch::asm!("lidt [{}]", in(reg) &idtr, options(readonly, nostack, preserves_flags));
        }
        true
    }

    pub const fn user_page_address_valid(address: u64) -> bool {
        address >= USER_PAGE_BASE
            && address < USER_PAGE_BASE + USER_PAGE_WINDOW_SIZE
            && address & (PAGE_SIZE - 1) == 0
    }

    pub fn invalidate_user_page(address: u64) -> bool {
        if !user_page_address_valid(address) {
            return false;
        }
        // SAFETY: The address is restricted to the fixed, page-aligned user
        // window; callers cannot request an arbitrary virtual or physical
        // address, and INVLPG only invalidates the current address space.
        unsafe {
            core::arch::asm!(
                "invlpg [{}]",
                in(reg) address,
                options(nostack, preserves_flags)
            );
        }
        true
    }

    pub const fn user_page_table_inputs_valid(cr3: u64, address: u64) -> bool {
        cr3 & (PAGE_SIZE - 1) == 0
            && cr3 >= FRAME_POOL_START
            && cr3 < FRAME_POOL_END
            && user_page_address_valid(address)
    }

    pub fn user_page_table_accessible(cr3: u64, address: u64, writable: bool) -> bool {
        if !user_page_table_inputs_valid(cr3, address) {
            return false;
        }
        const TABLE_ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
        const PRESENT_USER: u64 = 0x5;
        const WRITABLE: u64 = 0x2;
        const HUGE_PAGE: u64 = 1 << 7;
        let indices = [
            ((address >> 39) & 0x1ff) as usize,
            ((address >> 30) & 0x1ff) as usize,
            ((address >> 21) & 0x1ff) as usize,
            ((address >> 12) & 0x1ff) as usize,
        ];
        let table_address = |entry: u64, allow_write: bool, huge_allowed: bool| {
            if entry & PRESENT_USER != PRESENT_USER
                || (allow_write && entry & WRITABLE == 0)
                || (!huge_allowed && entry & HUGE_PAGE != 0)
            {
                return None;
            }
            let address = entry & TABLE_ADDRESS_MASK;
            (address >= FRAME_POOL_START && address < FRAME_POOL_END).then_some(address)
        };
        // SAFETY: cr3 and every descended table address are page-aligned and
        // bounded to the fixed frame pool before dereference; indices are four
        // 9-bit values, so no caller-controlled pointer or arbitrary memory
        // read is exposed. The function returns only an accessibility boolean.
        unsafe {
            let Some(pdpt) = table_address(
                (cr3 as *const u64).add(indices[0]).read(),
                writable,
                false,
            ) else {
                return false;
            };
            let Some(pd) = table_address(
                (pdpt as *const u64).add(indices[1]).read(),
                writable,
                false,
            ) else {
                return false;
            };
            let Some(pt) = table_address(
                (pd as *const u64).add(indices[2]).read(),
                writable,
                false,
            ) else {
                return false;
            };
            let leaf = (pt as *const u64).add(indices[3]).read();
            leaf & PRESENT_USER == PRESENT_USER && (!writable || leaf & WRITABLE != 0)
        }
    }

    const fn address_space_frame_valid(address: u64) -> bool {
        address & (PAGE_SIZE - 1) == 0
            && address >= FRAME_POOL_START
            && address < FRAME_POOL_END
    }

    pub const fn address_space_frame_inputs_valid(
        pml4: u64,
        pdpt: u64,
        pd: u64,
        pt: u64,
    ) -> bool {
        address_space_frame_valid(pml4)
            && address_space_frame_valid(pdpt)
            && address_space_frame_valid(pd)
            && address_space_frame_valid(pt)
            && pml4 != pdpt
            && pml4 != pd
            && pml4 != pt
            && pdpt != pd
            && pdpt != pt
            && pd != pt
    }

    pub fn build_user_address_space(pml4: u64, pdpt: u64, pd: u64, pt: u64) -> bool {
        if !address_space_frame_inputs_valid(pml4, pdpt, pd, pt) {
            return false;
        }
        // SAFETY: All four destination frames are page-aligned, distinct, and
        // bounded to the fixed frame pool before use. The only external source
        // is the linker-owned kernel identity-map table; no caller pointer or
        // arbitrary physical address is accepted.
        unsafe {
            core::ptr::write_bytes(pml4 as *mut u64, 0, 512);
            core::ptr::write_bytes(pdpt as *mut u64, 0, 512);
            core::ptr::write_bytes(pd as *mut u64, 0, 512);
            core::ptr::write_bytes(pt as *mut u64, 0, 512);
            (pml4 as *mut u64).add(0).write(pdpt | 0x7);
            (pdpt as *mut u64).add(0).write(
                core::ptr::addr_of!(__pd) as u64 | 0x3,
            );
            (pdpt as *mut u64).add(1).write(pd | 0x7);
            (pd as *mut u64).add(0).write(pt | 0x7);
        }
        true
    }

    const PAGE_MASK: u64 = PAGE_SIZE - 1;
    const ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
    const PRESENT: u64 = 1 << 0;
    const WRITABLE: u64 = 1 << 1;
    const USER: u64 = 1 << 2;
    pub const NO_EXECUTE: u64 = 1 << 63;
    const PF_R: u32 = 4;
    const PF_W: u32 = 2;
    const PF_X: u32 = 1;

    pub fn map_user_page(
        page_table_frame: u64,
        virtual_address: u64,
        physical_page: u64,
        segment_flags: u32,
        nx_enabled: bool,
    ) -> bool {
        if !address_space_frame_valid(page_table_frame)
            || !address_space_frame_valid(physical_page)
            || virtual_address < USER_PAGE_BASE
            || virtual_address >= USER_PAGE_BASE + USER_PAGE_WINDOW_SIZE
            || virtual_address & PAGE_MASK != 0
        {
            return false;
        }
        let index = ((virtual_address - USER_PAGE_BASE) / PAGE_SIZE) as usize;
        if index >= 512
            || segment_flags & !(PF_R | PF_W | PF_X) != 0
            || segment_flags & PF_R == 0
            || segment_flags & (PF_W | PF_X) == (PF_W | PF_X)
            || segment_flags & PF_X == 0 && !nx_enabled
            || physical_page & !ADDRESS_MASK != 0
        {
            return false;
        }
        let mut entry = physical_page | PRESENT | USER;
        if segment_flags & PF_W != 0 {
            entry |= WRITABLE;
        }
        if segment_flags & PF_X == 0 {
            entry |= NO_EXECUTE;
        }
        // SAFETY: page_table_frame is validated as one aligned frame in the
        // fixed pool, and index is bounded to one 4-KiB page-table frame.
        // physical_page and all PTE bits are derived from validated integers;
        // no raw pointer or arbitrary physical address crosses this interface.
        unsafe { (page_table_frame as *mut u64).add(index).write(entry) };
        true
    }

    pub fn zero_frame(frame: u64) -> bool {
        if !address_space_frame_valid(frame) {
            return false;
        }
        // SAFETY: frame is page-aligned and bounded to the fixed frame pool;
        // the operation covers exactly one 4-KiB frame and accepts no pointer.
        unsafe { core::ptr::write_bytes(frame as *mut u8, 0, PAGE_SIZE as usize) };
        true
    }

    pub fn frame_is_zero(frame: u64) -> bool {
        if !address_space_frame_valid(frame) {
            return false;
        }
        // SAFETY: frame is page-aligned and bounded to the fixed frame pool;
        // the read covers exactly one 4-KiB frame and accepts no pointer.
        unsafe { core::slice::from_raw_parts(frame as *const u8, PAGE_SIZE as usize) }
            .iter()
            .all(|byte| *byte == 0)
    }

    pub fn enable_nx_if_supported() -> bool {
        let maximum = core::arch::x86_64::__cpuid(0x8000_0000).eax;
        let supported = maximum >= 0x8000_0001
            && (core::arch::x86_64::__cpuid(0x8000_0001).edx & (1 << 20)) != 0;
        let (cr0, efer_nxe) = unsafe {
            // SAFETY: This routine changes only the architectural CR0.WP and
            // EFER.NXE bits; no caller-supplied address, port, or pointer is
            // accepted, and the MSR index is the fixed IA32_EFER register.
            let cr0: u64;
            core::arch::asm!(
                "mov {}, cr0",
                out(reg) cr0,
                options(nomem, nostack, preserves_flags)
            );
            core::arch::asm!(
                "mov cr0, {}",
                in(reg) cr0 | (1 << 16),
                options(nomem, nostack, preserves_flags)
            );
            let low: u32;
            let high: u32;
            if supported {
                core::arch::asm!(
                    "rdmsr",
                    in("ecx") 0xc000_0080u32,
                    out("eax") low,
                    out("edx") high,
                    options(nomem, nostack)
                );
                core::arch::asm!(
                    "wrmsr",
                    in("ecx") 0xc000_0080u32,
                    in("eax") low | (1 << 11),
                    in("edx") high,
                    options(nomem, nostack)
                );
            } else {
                low = 0;
                high = 0;
            }
            let final_cr0: u64;
            core::arch::asm!(
                "mov {}, cr0",
                out(reg) final_cr0,
                options(nomem, nostack, preserves_flags)
            );
            let final_low: u32;
            let final_high: u32;
            core::arch::asm!(
                "rdmsr",
                in("ecx") 0xc000_0080u32,
                out("eax") final_low,
                out("edx") final_high,
                options(nomem, nostack)
            );
            let _ = (low, high);
            (final_cr0, ((final_high as u64) << 32) | final_low as u64)
        };
        supported && cr0 & (1 << 16) != 0 && efer_nxe & (1 << 11) != 0
    }

    pub fn vga_cursor_position() -> (usize, usize) {
        (
            VGA_ROW.load(Ordering::Relaxed),
            VGA_COLUMN.load(Ordering::Relaxed),
        )
    }

    pub fn vga_set_cursor_position(row: usize, column: usize) -> bool {
        if row >= VGA_ROWS || column >= VGA_COLUMNS {
            return false;
        }
        VGA_ROW.store(row, Ordering::Relaxed);
        VGA_COLUMN.store(column, Ordering::Relaxed);
        true
    }

    pub fn vga_clear_or_scroll(row: usize) -> bool {
        if row > VGA_ROWS {
            return false;
        }
        // SAFETY: The address is the fixed VGA text aperture and all offsets
        // are bounded to the 25x80 text window; no caller-supplied address is
        // converted to a pointer.
        unsafe {
            let video = VGA_TEXT_BASE as *mut u16;
            if row == VGA_ROWS {
                core::ptr::copy(video.add(VGA_COLUMNS), video, (VGA_ROWS - 1) * VGA_COLUMNS);
                for column in 0..VGA_COLUMNS {
                    video.add((VGA_ROWS - 1) * VGA_COLUMNS + column)
                        .write_volatile(0x0720);
                }
            } else {
                for column in 0..VGA_COLUMNS {
                    video.add(row * VGA_COLUMNS + column).write_volatile(0x0720);
                }
            }
        }
        true
    }

    pub fn vga_write_cell(row: usize, column: usize, value: u16) -> bool {
        let Some(offset) = super::vga_cell_offset(row, column) else { return false; };
        // SAFETY: The fixed VGA text aperture and both indices are bounded by
        // the closed 25x80 window; no arbitrary physical address is exposed.
        unsafe {
            (VGA_TEXT_BASE as *mut u16).add(offset).write_volatile(value);
        }
        true
    }

    const fn io_port(register: X86IoPort) -> u16 {
        match register {
            X86IoPort::Ps2Data => 0x60,
            X86IoPort::Ps2StatusCommand => 0x64,
            X86IoPort::PicMasterCommand => 0x20,
            X86IoPort::PicMasterData => 0x21,
            X86IoPort::PicSlaveCommand => 0xa0,
            X86IoPort::PicSlaveData => 0xa1,
            X86IoPort::PitChannel0 => 0x40,
            X86IoPort::PitCommand => 0x43,
            X86IoPort::SerialData => 0x3f8,
            X86IoPort::SerialInterruptEnable => 0x3f9,
            X86IoPort::SerialInterruptIdentFifo => 0x3fa,
            X86IoPort::SerialLineControl => 0x3fb,
            X86IoPort::SerialModemControl => 0x3fc,
            X86IoPort::SerialLineStatus => 0x3fd,
            X86IoPort::VgaCursorIndex => 0x3d4,
            X86IoPort::VgaCursorData => 0x3d5,
            X86IoPort::DebugExit => 0xf4,
        }
    }

    pub fn io_read_u8(register: X86IoPort) -> u8 {
        let value: u8;
        // SAFETY: X86IoPort is a closed set of fixed legacy device ports.
        // Callers cannot provide an arbitrary port or memory address.
        unsafe {
            core::arch::asm!(
                "in al, dx",
                in("dx") io_port(register),
                out("al") value,
                options(nomem, nostack, preserves_flags)
            );
        }
        value
    }

    pub fn io_write_u8(register: X86IoPort, value: u8) {
        // SAFETY: X86IoPort maps only to the fixed legacy device set; value is
        // passed by register and cannot become an address.
        unsafe {
            core::arch::asm!(
                "out dx, al",
                in("dx") io_port(register),
                in("al") value,
                options(nomem, nostack, preserves_flags)
            );
        }
    }

    const fn ata_port(register: AtaRegister) -> u16 {
        match register {
            AtaRegister::Data => 0x1f0,
            AtaRegister::Error => 0x1f1,
            AtaRegister::SectorCount => 0x1f2,
            AtaRegister::LbaLow => 0x1f3,
            AtaRegister::LbaMid => 0x1f4,
            AtaRegister::LbaHigh => 0x1f5,
            AtaRegister::DriveHead => 0x1f6,
            AtaRegister::StatusCommand => 0x1f7,
            AtaRegister::AltStatusControl => 0x3f6,
        }
    }

    pub fn ata_read_u8(register: AtaRegister) -> u8 {
        let value: u8;
        // SAFETY: AtaRegister is a closed set of validated ATA registers.
        // Callers cannot provide an arbitrary port or memory address.
        unsafe {
            core::arch::asm!(
                "in al, dx",
                in("dx") ata_port(register),
                out("al") value,
                options(nomem, nostack, preserves_flags)
            );
        }
        value
    }

    pub fn ata_write_u8(register: AtaRegister, value: u8) {
        // SAFETY: AtaRegister maps only to the closed ATA register set; value
        // is passed by register and cannot become an address.
        unsafe {
            core::arch::asm!(
                "out dx, al",
                in("dx") ata_port(register),
                in("al") value,
                options(nomem, nostack, preserves_flags)
            );
        }
    }

    pub fn ata_read_data_u16() -> u16 {
        let value: u16;
        // SAFETY: The destination is the fixed ATA data register selected by
        // this HAL; no arbitrary port or physical memory access is exposed.
        unsafe {
            core::arch::asm!(
                "in ax, dx",
                in("dx") ata_port(AtaRegister::Data),
                out("ax") value,
                options(nomem, nostack, preserves_flags)
            );
        }
        value
    }

    pub fn ata_write_data_u16(value: u16) {
        // SAFETY: The destination is the fixed ATA data register selected by
        // this HAL; callers cannot provide a raw port or physical address.
        unsafe {
            core::arch::asm!(
                "out dx, ax",
                in("dx") ata_port(AtaRegister::Data),
                in("ax") value,
                options(nomem, nostack, preserves_flags)
            );
        }
    }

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

    #[test]
    fn ata_port_boundary_rejects_unlisted_and_out_of_range_ports() {
        assert_eq!(
            super::AtaRegister::from_port(0x1f0),
            Some(super::AtaRegister::Data)
        );
        assert_eq!(super::AtaRegister::from_port(0), None);
        assert_eq!(super::AtaRegister::from_port(0x1f8), None);
        assert_eq!(super::AtaRegister::from_port(u16::MAX), None);
    }

    #[test]
    fn x86_io_port_boundary_rejects_unlisted_and_out_of_range_ports() {
        assert_eq!(
            super::X86IoPort::from_port(0x3f8),
            Some(super::X86IoPort::SerialData)
        );
        assert_eq!(super::X86IoPort::from_port(0x62), None);
        assert_eq!(super::X86IoPort::from_port(0x3fe), None);
        assert_eq!(super::X86IoPort::from_port(u16::MAX), None);
    }

    #[test]
    fn vga_cell_boundary_rejects_out_of_range_coordinates() {
        assert_eq!(super::vga_cell_offset(0, 0), Some(0));
        assert_eq!(super::vga_cell_offset(24, 79), Some(24 * 80 + 79));
        assert_eq!(super::vga_cell_offset(25, 0), None);
        assert_eq!(super::vga_cell_offset(0, 80), None);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn vga_cursor_state_rejects_out_of_range_coordinates() {
        assert!(super::x86_64::vga_set_cursor_position(3, 7));
        assert_eq!(super::x86_64::vga_cursor_position(), (3, 7));
        assert!(!super::x86_64::vga_set_cursor_position(25, 0));
        assert!(!super::x86_64::vga_set_cursor_position(0, 80));
        assert_eq!(super::x86_64::vga_cursor_position(), (3, 7));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn tss_stack_top_boundary_rejects_zero_and_unaligned_values() {
        assert!(super::x86_64::tss_stack_top_valid(0x8000));
        assert!(!super::x86_64::tss_stack_top_valid(0));
        assert!(!super::x86_64::tss_stack_top_valid(0x8001));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn task_context_state_rejects_invalid_handles_fail_closed() {
        assert!(super::x86_64::task_slot_index_valid(0));
        assert!(super::x86_64::task_slot_index_valid(2));
        assert!(!super::x86_64::task_slot_index_valid(3));
        assert!(super::x86_64::set_current_task_index(1));
        assert_eq!(super::x86_64::current_task_index(), 1);
        assert!(!super::x86_64::set_current_task_index(3));
        assert_eq!(super::x86_64::current_task_index(), 1);
        assert!(!super::x86_64::set_current_task_id(0));
        assert!(super::x86_64::set_current_task_id(7));
        assert_eq!(super::x86_64::current_task_id(), 7);
        super::x86_64::set_idle_context_active(true);
        assert!(super::x86_64::idle_context_active());
        super::x86_64::set_idle_context_active(false);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn fpu_state_handles_reject_out_of_range_slots() {
        assert!(super::x86_64::clear_fpu_state(0));
        assert!(super::x86_64::copy_fpu_state(0, 1));
        assert!(super::x86_64::copy_fpu_state(1, 1));
        assert!(!super::x86_64::clear_fpu_state(3));
        assert!(!super::x86_64::copy_fpu_state(0, 3));
        assert!(!super::x86_64::copy_fpu_state(3, 0));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn user_page_invalidation_boundary_rejects_unaligned_and_outside_addresses() {
        assert!(super::x86_64::user_page_address_valid(0x4000_0000));
        assert!(super::x86_64::user_page_address_valid(0x401f_f000));
        assert!(!super::x86_64::user_page_address_valid(0x3fff_f000));
        assert!(!super::x86_64::user_page_address_valid(0x4200_0000));
        assert!(!super::x86_64::user_page_address_valid(0x4000_0001));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn user_page_table_boundary_rejects_unaligned_or_out_of_pool_roots() {
        assert!(super::x86_64::user_page_table_inputs_valid(0x0010_0000, 0x4000_0000));
        assert!(!super::x86_64::user_page_table_inputs_valid(0x0010_0001, 0x4000_0000));
        assert!(!super::x86_64::user_page_table_inputs_valid(0, 0x4000_0000));
        assert!(!super::x86_64::user_page_table_inputs_valid(0x4000_0000, 0x4000_0000));
        assert!(!super::x86_64::user_page_table_inputs_valid(0x0010_0000, 0x4200_0000));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn address_space_frame_boundary_rejects_overlap_unaligned_and_out_of_pool() {
        assert!(super::x86_64::address_space_frame_inputs_valid(
            0x0010_0000,
            0x0010_1000,
            0x0010_2000,
            0x0010_3000,
        ));
        assert!(!super::x86_64::address_space_frame_inputs_valid(
            0x0010_0001,
            0x0010_1000,
            0x0010_2000,
            0x0010_3000,
        ));
        assert!(!super::x86_64::address_space_frame_inputs_valid(
            0x0010_0000,
            0x0010_0000,
            0x0010_2000,
            0x0010_3000,
        ));
        assert!(!super::x86_64::address_space_frame_inputs_valid(
            0x0010_0000,
            0x0010_1000,
            0x4000_0000,
            0x0010_3000,
        ));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn user_page_write_boundary_rejects_invalid_handles_and_permissions() {
        assert!(!super::x86_64::map_user_page(
            0x0010_0001,
            0x4000_0000,
            0x0010_1000,
            4,
            true,
        ));
        assert!(!super::x86_64::map_user_page(
            0x0010_0000,
            0x4020_0000,
            0x0010_1000,
            4,
            true,
        ));
        assert!(!super::x86_64::map_user_page(
            0x0010_0000,
            0x4000_0000,
            0x0010_1000,
            6,
            true,
        ));
        assert!(!super::x86_64::map_user_page(
            0x0010_0000,
            0x4000_0000,
            0x4000_0000,
            4,
            true,
        ));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn frame_ownership_primitives_reject_invalid_handles_without_writing() {
        assert!(!super::x86_64::zero_frame(0));
        assert!(!super::x86_64::zero_frame(0x000f_f000));
        assert!(!super::x86_64::zero_frame(0x4000_0000));
        assert!(!super::x86_64::frame_is_zero(0));
        assert!(!super::x86_64::frame_is_zero(0x4000_0000));
    }
}
