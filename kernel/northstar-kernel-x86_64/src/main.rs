#![no_std]
#![no_main]

use core::arch::asm;
use core::mem::{size_of, MaybeUninit};
use core::panic::PanicInfo;
use core::ptr::{addr_of, addr_of_mut, copy_nonoverlapping, write_bytes};
use northstar_kernel_core::{
    AuditRecord, Kernel, KernelError, KernelReply, Operation, Outcome, Syscall, SyscallContext,
    TaskClass, TaskId, TaskState, ROOT_PRINCIPAL_ID, ROOT_TASK_ID,
};

const PAGE_SIZE: usize = 4096;
const USER_BASE: u64 = 0x4000_0000;
const USER_CODE: u64 = USER_BASE;
const USER_STACK_TOP: u64 = USER_BASE + 0x2000;
const KERNEL_CODE_SELECTOR: u16 = 0x18;
const USER_DATA_SELECTOR: u64 = 0x23;
const USER_CODE_SELECTOR: u64 = 0x2b;
const TSS_SELECTOR: u16 = 0x30;
const IDT_SYSCALL_VECTOR: u64 = 128;

const SYS_REPORT: u64 = 1;
const SYS_YIELD: u64 = 2;
const SYS_EXIT: u64 = 3;
const SYS_TERMINATE: u64 = 4;
const ABI_PERMISSION_DENIED: i64 = -2;
const ABI_TASK_NOT_FOUND: i64 = -3;
const ABI_INVALID_STATE: i64 = -4;
const ABI_AUDIT_FULL: i64 = -5;
const ABI_UNSUPPORTED: i64 = -38;

#[repr(C, align(4096))]
struct PageTable([u64; 512]);

#[repr(C, align(4096))]
struct Page([u8; PAGE_SIZE]);

/*
 * This exactly follows the architectural long-mode TSS byte layout. The I/O
 * bitmap offset is set to 104 while the descriptor limit is 103, so CPL3 I/O
 * instructions are denied. All user RFLAGS have IOPL=0 and IF=0 as well.
 */
#[repr(C, align(16))]
struct TssBytes([u8; 104]);

#[repr(C)]
#[derive(Clone, Copy)]
struct TrapFrame {
    r15: u64,
    r14: u64,
    r13: u64,
    r12: u64,
    r11: u64,
    r10: u64,
    r9: u64,
    r8: u64,
    rbp: u64,
    rdi: u64,
    rsi: u64,
    rdx: u64,
    rcx: u64,
    rbx: u64,
    rax: u64,
    vector: u64,
    error_code: u64,
    rip: u64,
    cs: u64,
    rflags: u64,
    rsp: u64,
    ss: u64,
}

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

#[derive(Clone, Copy)]
struct RuntimeTask {
    task_id: TaskId,
    cr3: u64,
    kernel_stack_top: u64,
    saved_frame: *mut TrapFrame,
}

const EMPTY_RUNTIME_TASK: RuntimeTask = RuntimeTask {
    task_id: ROOT_TASK_ID,
    cr3: 0,
    kernel_stack_top: 0,
    saved_frame: core::ptr::null_mut(),
};
const EMPTY_IDT_ENTRY: IdtEntry = IdtEntry {
    offset_low: 0,
    selector: 0,
    ist: 0,
    attributes: 0,
    offset_middle: 0,
    offset_high: 0,
    reserved: 0,
};

static mut KERNEL: MaybeUninit<Kernel> = MaybeUninit::uninit();
static mut IDT: [IdtEntry; 256] = [EMPTY_IDT_ENTRY; 256];
static mut TSS_BYTES: TssBytes = TssBytes([0; 104]);
static mut RUNTIME_TASKS: [RuntimeTask; 2] = [EMPTY_RUNTIME_TASK; 2];
static mut CURRENT_TASK_INDEX: usize = 0;
static mut CURRENT_TASK_ID: u32 = ROOT_TASK_ID.get();
static mut OBSERVED_RING3_MASK: u8 = 0;
static mut OBSERVED_SWITCHES: u32 = 0;
static mut OBSERVED_DENIAL: bool = false;
static mut OBSERVED_PRIVATE_WRITE: bool = false;
static mut OBSERVED_USER_FAULT: bool = false;

static mut TASK_A_PML4: PageTable = PageTable([0; 512]);
static mut TASK_A_PDPT: PageTable = PageTable([0; 512]);
static mut TASK_A_PD: PageTable = PageTable([0; 512]);
static mut TASK_A_PT: PageTable = PageTable([0; 512]);
static mut TASK_B_PML4: PageTable = PageTable([0; 512]);
static mut TASK_B_PDPT: PageTable = PageTable([0; 512]);
static mut TASK_B_PD: PageTable = PageTable([0; 512]);
static mut TASK_B_PT: PageTable = PageTable([0; 512]);

static mut USER_A_CODE: Page = Page([0; PAGE_SIZE]);
static mut USER_A_STACK: Page = Page([0; PAGE_SIZE]);
static mut USER_B_CODE: Page = Page([0; PAGE_SIZE]);
static mut USER_B_STACK: Page = Page([0; PAGE_SIZE]);
static mut USER_B_PRIVATE: Page = Page([0; PAGE_SIZE]);
static mut TASK_A_KERNEL_STACK: Page = Page([0; PAGE_SIZE]);
static mut TASK_B_KERNEL_STACK: Page = Page([0; PAGE_SIZE]);

unsafe extern "C" {
    static isr_stub_table: [u64; 256];
    static mut gdt_tss_low: u64;
    static mut gdt_tss_high: u64;
    static mut __pd: [u64; 512];
    static user_a_image_start: u8;
    static user_a_image_end: u8;
    static user_b_image_start: u8;
    static user_b_image_end: u8;
    fn enter_user_frame(frame: *mut TrapFrame) -> !;
}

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
    port_out(0x3f9, 0x00);
    port_out(0x3fb, 0x80);
    port_out(0x3f8, 0x01);
    port_out(0x3f9, 0x00);
    port_out(0x3fb, 0x03);
    port_out(0x3fa, 0xc7);
    port_out(0x3fc, 0x0b);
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

fn serial_write_hex(value: u64) {
    serial_write(b"0x");
    for shift in (0..16).rev() {
        let digit = ((value >> (shift * 4)) & 0xf) as u8;
        serial_write_byte(if digit < 10 {
            b'0' + digit
        } else {
            b'a' + digit - 10
        });
    }
}

fn serial_write_u32(mut value: u32) {
    let mut digits = [0u8; 10];
    let mut count = 0usize;
    if value == 0 {
        serial_write_byte(b'0');
        return;
    }
    while value != 0 && count < digits.len() {
        digits[count] = b'0' + (value % 10) as u8;
        value /= 10;
        count += 1;
    }
    while count != 0 {
        count -= 1;
        serial_write_byte(digits[count]);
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
        unsafe { asm!("cli; hlt", options(nomem, nostack)) };
    }
}

unsafe fn kernel_mut() -> &'static mut Kernel {
    unsafe { (&mut *addr_of_mut!(KERNEL)).assume_init_mut() }
}

fn root_dispatch(kernel: &mut Kernel, call: Syscall) -> Result<KernelReply, KernelError> {
    let context = unsafe { SyscallContext::from_arch_current_task(ROOT_TASK_ID.get()) };
    kernel.dispatch(context, call)
}

fn dispatch_from_trap(
    kernel: &mut Kernel,
    current_task_id: u32,
    call: Syscall,
) -> Result<KernelReply, KernelError> {
    /* This ID is loaded only from CURRENT_TASK_ID, set by the kernel scheduler. */
    let context = unsafe { SyscallContext::from_arch_current_task(current_task_id) };
    kernel.dispatch(context, call)
}

fn syscall_error(error: KernelError) -> i64 {
    match error {
        KernelError::PermissionDenied | KernelError::RootProtected => ABI_PERMISSION_DENIED,
        KernelError::TaskNotFound | KernelError::InvalidCaller => ABI_TASK_NOT_FOUND,
        KernelError::InvalidTaskState => ABI_INVALID_STATE,
        KernelError::AuditFull => ABI_AUDIT_FULL,
        KernelError::TaskTableFull
        | KernelError::PrincipalTableFull
        | KernelError::IdentifierExhausted => ABI_INVALID_STATE,
    }
}

fn task_id_from_raw(kernel: &Kernel, raw_id: u32) -> Option<TaskId> {
    kernel.lookup_task_id(raw_id)
}

fn cr3_for_task(index: usize) -> u64 {
    unsafe { addr_of!(RUNTIME_TASKS).read()[index].cr3 }
}

fn kernel_stack_for_task(index: usize) -> u64 {
    unsafe { addr_of!(RUNTIME_TASKS).read()[index].kernel_stack_top }
}

fn current_index() -> usize {
    unsafe { addr_of!(CURRENT_TASK_INDEX).read() }
}

fn current_id() -> u32 {
    unsafe { addr_of!(CURRENT_TASK_ID).read() }
}

fn set_tss_rsp0(stack_top: u64) {
    unsafe {
        let tss = addr_of_mut!(TSS_BYTES.0).cast::<u8>();
        tss.add(4).cast::<u64>().write_unaligned(stack_top);
    }
}

fn enable_nx_if_supported() -> bool {
    let maximum = core::arch::x86_64::__cpuid(0x8000_0000).eax;
    let supported =
        maximum >= 0x8000_0001 && (core::arch::x86_64::__cpuid(0x8000_0001).edx & (1 << 20)) != 0;
    unsafe {
        let cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        asm!(
            "mov cr0, {}",
            in(reg) cr0 | (1 << 16),
            options(nomem, nostack, preserves_flags)
        );
    }
    if supported {
        unsafe {
            let low: u32;
            let high: u32;
            asm!(
                "rdmsr",
                in("ecx") 0xc000_0080u32,
                out("eax") low,
                out("edx") high,
                options(nomem, nostack)
            );
            asm!(
                "wrmsr",
                in("ecx") 0xc000_0080u32,
                in("eax") low | (1 << 11),
                in("edx") high,
                options(nomem, nostack)
            );
        }
    }
    supported
}

unsafe fn build_address_space(
    pml4: *mut u64,
    pdpt: *mut u64,
    pd: *mut u64,
    pt: *mut u64,
    code_page: *const Page,
    stack_page: *const Page,
    private_page: Option<*const Page>,
    nx_enabled: bool,
) -> u64 {
    unsafe {
        write_bytes(pml4, 0, 512);
        write_bytes(pdpt, 0, 512);
        write_bytes(pd, 0, 512);
        write_bytes(pt, 0, 512);

        let pml4_address = pml4 as u64;
        let pdpt_address = pdpt as u64;
        let pd_address = pd as u64;
        let pt_address = pt as u64;
        pml4.add(0).write(pdpt_address | 0x7); // P|W|U; leafs still enforce supervisor
        pdpt.add(0).write(addr_of!(__pd) as u64 | 0x3); // shared kernel identity map
        pdpt.add(1).write(pd_address | 0x7); // private 1..2 GiB user window
        pd.add(0).write(pt_address | 0x7);

        let nx = if nx_enabled { 1u64 << 63 } else { 0 };
        pt.add(0).write(code_page as u64 | 0x5); // user, present, read/execute
        pt.add(1).write(stack_page as u64 | 0x7 | nx); // user read/write, NX where supported
        if let Some(private) = private_page {
            pt.add(3).write(private as u64 | 0x7 | nx);
        }
        pml4_address
    }
}

fn copy_user_images() -> Result<(), &'static [u8]> {
    unsafe {
        let a_start = addr_of!(user_a_image_start) as usize;
        let a_end = addr_of!(user_a_image_end) as usize;
        let b_start = addr_of!(user_b_image_start) as usize;
        let b_end = addr_of!(user_b_image_end) as usize;
        let a_size = a_end.saturating_sub(a_start);
        let b_size = b_end.saturating_sub(b_start);
        if a_size == 0 || b_size == 0 || a_size > PAGE_SIZE || b_size > PAGE_SIZE {
            return Err(b"NORTHSTAR_KERNEL_FAIL invalid_user_image_size\r\n");
        }
        copy_nonoverlapping(
            a_start as *const u8,
            addr_of_mut!(USER_A_CODE.0).cast::<u8>(),
            a_size,
        );
        copy_nonoverlapping(
            b_start as *const u8,
            addr_of_mut!(USER_B_CODE.0).cast::<u8>(),
            b_size,
        );
    }
    Ok(())
}

fn initialize_runtime_tasks(task_a: TaskId, task_b: TaskId) -> bool {
    if copy_user_images().is_err() {
        return false;
    }
    let nx_enabled = enable_nx_if_supported();
    unsafe {
        let a_stack_top = addr_of!(TASK_A_KERNEL_STACK) as u64 + PAGE_SIZE as u64;
        let b_stack_top = addr_of!(TASK_B_KERNEL_STACK) as u64 + PAGE_SIZE as u64;
        let a_cr3 = build_address_space(
            addr_of_mut!(TASK_A_PML4.0).cast::<u64>(),
            addr_of_mut!(TASK_A_PDPT.0).cast::<u64>(),
            addr_of_mut!(TASK_A_PD.0).cast::<u64>(),
            addr_of_mut!(TASK_A_PT.0).cast::<u64>(),
            addr_of!(USER_A_CODE),
            addr_of!(USER_A_STACK),
            None,
            nx_enabled,
        );
        let b_cr3 = build_address_space(
            addr_of_mut!(TASK_B_PML4.0).cast::<u64>(),
            addr_of_mut!(TASK_B_PDPT.0).cast::<u64>(),
            addr_of_mut!(TASK_B_PD.0).cast::<u64>(),
            addr_of_mut!(TASK_B_PT.0).cast::<u64>(),
            addr_of!(USER_B_CODE),
            addr_of!(USER_B_STACK),
            Some(addr_of!(USER_B_PRIVATE)),
            nx_enabled,
        );
        addr_of_mut!(RUNTIME_TASKS).write([
            RuntimeTask {
                task_id: task_a,
                cr3: a_cr3,
                kernel_stack_top: a_stack_top,
                saved_frame: core::ptr::null_mut(),
            },
            RuntimeTask {
                task_id: task_b,
                cr3: b_cr3,
                kernel_stack_top: b_stack_top,
                saved_frame: core::ptr::null_mut(),
            },
        ]);
        set_tss_rsp0(a_stack_top);
    }
    true
}

fn install_tss_and_idt() {
    unsafe {
        let tss_bytes = addr_of_mut!(TSS_BYTES.0).cast::<u8>();
        write_bytes(tss_bytes, 0, 104);
        set_tss_rsp0(kernel_stack_for_task(0));
        tss_bytes.add(102).cast::<u16>().write_unaligned(104u16);
        let base = tss_bytes as u64;
        let limit = (size_of::<TssBytes>() - 1) as u64;
        let low = (limit & 0xffff)
            | ((base & 0xffff) << 16)
            | (((base >> 16) & 0xff) << 32)
            | (0x89u64 << 40)
            | (((limit >> 16) & 0xf) << 48)
            | (((base >> 24) & 0xff) << 56);
        let high = base >> 32;
        addr_of_mut!(gdt_tss_low).write_unaligned(low);
        addr_of_mut!(gdt_tss_high).write_unaligned(high);
        asm!("ltr {0:x}", in(reg) TSS_SELECTOR, options(nomem, nostack, preserves_flags));

        let idt_ptr = addr_of_mut!(IDT).cast::<IdtEntry>();
        let stubs = addr_of!(isr_stub_table).cast::<u64>();
        for vector in 0..256usize {
            let handler = stubs.add(vector).read() as u64;
            let attributes = if vector as u64 == IDT_SYSCALL_VECTOR {
                0xee
            } else {
                0x8e
            };
            idt_ptr.add(vector).write(IdtEntry {
                offset_low: handler as u16,
                selector: KERNEL_CODE_SELECTOR,
                ist: 0,
                attributes,
                offset_middle: (handler >> 16) as u16,
                offset_high: (handler >> 32) as u32,
                reserved: 0,
            });
        }
        let idtr = IdtRegister {
            limit: (size_of::<IdtEntry>() * 256 - 1) as u16,
            base: idt_ptr as u64,
        };
        asm!("lidt [{}]", in(reg) &idtr, options(readonly, nostack, preserves_flags));
    }
}

unsafe fn make_initial_frame(index: usize, user_rip: u64) -> *mut TrapFrame {
    unsafe {
        let stack_top = kernel_stack_for_task(index) as *mut u8;
        let frame = stack_top.sub(size_of::<TrapFrame>()).cast::<TrapFrame>();
        frame.write(TrapFrame {
            r15: 0,
            r14: 0,
            r13: 0,
            r12: 0,
            r11: 0,
            r10: 0,
            r9: 0,
            r8: 0,
            rbp: 0,
            rdi: 0,
            rsi: 0,
            rdx: 0,
            rcx: 0,
            rbx: 0,
            rax: 0,
            vector: IDT_SYSCALL_VECTOR,
            error_code: 0,
            rip: user_rip,
            cs: USER_CODE_SELECTOR,
            rflags: 0x2, // reserved bit only: IF=0, IOPL=0, DF=0
            rsp: USER_STACK_TOP,
            ss: USER_DATA_SELECTOR,
        });
        frame
    }
}

fn emit_marker(task_index: usize, marker: u64) -> i64 {
    match (task_index, marker) {
        (0, 1) => {
            unsafe {
                addr_of_mut!(OBSERVED_RING3_MASK).write(addr_of!(OBSERVED_RING3_MASK).read() | 1);
            }
            serial_write(b"NORTHSTAR_CPL3_ENTER task=2 cpl=3\r\n");
            0
        }
        (1, 2) => {
            unsafe {
                addr_of_mut!(OBSERVED_RING3_MASK).write(addr_of!(OBSERVED_RING3_MASK).read() | 2);
            }
            serial_write(b"NORTHSTAR_CPL3_ENTER task=3 cpl=3\r\n");
            0
        }
        (0, 3) => {
            if unsafe { addr_of!(OBSERVED_DENIAL).read() } {
                serial_write(b"NORTHSTAR_DENIED_RETURN_OK task=2\r\n");
                0
            } else {
                serial_write(b"NORTHSTAR_KERNEL_FAIL denial_not_observed\r\n");
                -1
            }
        }
        (1, 4) => {
            unsafe { addr_of_mut!(OBSERVED_PRIVATE_WRITE).write(true) };
            serial_write(b"NORTHSTAR_PRIVATE_PAGE_WRITE_OK owner_task=3\r\n");
            0
        }
        _ => {
            serial_write(b"NORTHSTAR_SYSCALL_REJECTED invalid_report\r\n");
            ABI_UNSUPPORTED
        }
    }
}

fn start_ready_task(kernel: &mut Kernel, index: usize) -> Option<*mut TrapFrame> {
    let runtime = unsafe { addr_of!(RUNTIME_TASKS).read()[index] };
    let task_id = runtime.task_id;
    if !matches!(
        root_dispatch(kernel, Syscall::StartTask { task_id }),
        Ok(KernelReply::TaskStarted(_))
    ) {
        serial_write(b"NORTHSTAR_KERNEL_FAIL scheduler_start_rejected\r\n");
        return None;
    }
    unsafe {
        let previous = addr_of!(CURRENT_TASK_INDEX).read();
        if previous != index {
            let from = addr_of!(CURRENT_TASK_ID).read();
            serial_write(b"NORTHSTAR_SCHED_SWITCH from=");
            serial_write_u32(from);
            serial_write(b" to=");
            serial_write_u32(runtime.task_id.get());
            serial_write(b"\r\n");
            addr_of_mut!(OBSERVED_SWITCHES).write(addr_of!(OBSERVED_SWITCHES).read() + 1);
        }
        addr_of_mut!(CURRENT_TASK_INDEX).write(index);
        addr_of_mut!(CURRENT_TASK_ID).write(runtime.task_id.get());
        set_tss_rsp0(runtime.kernel_stack_top);
        asm!("mov cr3, {}", in(reg) runtime.cr3, options(nostack, preserves_flags));
    }
    let frame = if runtime.saved_frame.is_null() {
        unsafe { make_initial_frame(index, USER_CODE) }
    } else {
        runtime.saved_frame
    };
    Some(frame)
}

fn schedule_after_current(frame: *mut TrapFrame) -> *mut TrapFrame {
    let previous = current_index();
    unsafe {
        let tasks = addr_of_mut!(RUNTIME_TASKS).cast::<RuntimeTask>();
        let mut current = tasks.add(previous).read();
        current.saved_frame = frame;
        tasks.add(previous).write(current);
    }
    let kernel = unsafe { kernel_mut() };
    for offset in 1..=2 {
        let candidate = (previous + offset) % 2;
        let runtime = unsafe { addr_of!(RUNTIME_TASKS).read()[candidate] };
        let state = kernel
            .task_record(runtime.task_id)
            .map(|record| record.state);
        if state == Some(TaskState::Ready) {
            return start_ready_task(kernel, candidate).unwrap_or(core::ptr::null_mut());
        }
    }
    core::ptr::null_mut()
}

fn handle_syscall(frame: &mut TrapFrame) -> *mut TrapFrame {
    let index = current_index();
    let task_id = current_id();
    match frame.rax {
        SYS_REPORT => {
            frame.rax = emit_marker(index, frame.rdi) as u64;
            frame as *mut TrapFrame
        }
        SYS_YIELD => {
            let result = {
                let kernel = unsafe { kernel_mut() };
                dispatch_from_trap(kernel, task_id, Syscall::YieldSelf)
            };
            match result {
                Ok(KernelReply::TaskYielded(_)) => {
                    frame.rax = 0;
                    schedule_after_current(frame)
                }
                Err(error) => {
                    frame.rax = syscall_error(error) as u64;
                    frame as *mut TrapFrame
                }
                _ => {
                    frame.rax = ABI_INVALID_STATE as u64;
                    frame as *mut TrapFrame
                }
            }
        }
        SYS_EXIT => {
            let result = {
                let kernel = unsafe { kernel_mut() };
                dispatch_from_trap(
                    kernel,
                    task_id,
                    Syscall::ExitSelf {
                        exit_code: frame.rdi as i32,
                    },
                )
            };
            match result {
                Ok(KernelReply::TaskExited(_)) => {
                    serial_write(b"NORTHSTAR_TASK_EXITED task=");
                    serial_write_u32(task_id);
                    serial_write(b"\r\n");
                    schedule_after_current(frame)
                }
                Err(error) => {
                    frame.rax = syscall_error(error) as u64;
                    frame as *mut TrapFrame
                }
                _ => {
                    frame.rax = ABI_INVALID_STATE as u64;
                    frame as *mut TrapFrame
                }
            }
        }
        SYS_TERMINATE => {
            let target_raw = frame.rdi as u32;
            let result = {
                let kernel = unsafe { kernel_mut() };
                task_id_from_raw(kernel, target_raw).map(|target| {
                    dispatch_from_trap(
                        kernel,
                        task_id,
                        Syscall::TerminateTask {
                            task_id: target,
                            exit_code: frame.rsi as i32,
                        },
                    )
                })
            };
            match result {
                Some(Err(KernelError::PermissionDenied)) => {
                    unsafe { addr_of_mut!(OBSERVED_DENIAL).write(true) };
                    serial_write(b"NORTHSTAR_SYSCALL_DENIED actor=");
                    serial_write_u32(task_id);
                    serial_write(b" target=");
                    serial_write_u32(target_raw);
                    serial_write(b" reason=permission_denied\r\n");
                    frame.rax = ABI_PERMISSION_DENIED as u64;
                    frame as *mut TrapFrame
                }
                Some(Ok(_)) => {
                    serial_write(b"NORTHSTAR_KERNEL_FAIL untrusted_terminate_succeeded\r\n");
                    frame.rax = ABI_INVALID_STATE as u64;
                    frame as *mut TrapFrame
                }
                Some(Err(error)) => {
                    frame.rax = syscall_error(error) as u64;
                    frame as *mut TrapFrame
                }
                None => {
                    frame.rax = ABI_TASK_NOT_FOUND as u64;
                    frame as *mut TrapFrame
                }
            }
        }
        _ => {
            serial_write(b"NORTHSTAR_SYSCALL_REJECTED unsupported_number\r\n");
            frame.rax = ABI_UNSUPPORTED as u64;
            frame as *mut TrapFrame
        }
    }
}

fn handle_user_fault(frame: &mut TrapFrame) -> *mut TrapFrame {
    let task_id = current_id();
    let address: u64;
    unsafe { asm!("mov {}, cr2", out(reg) address, options(nomem, nostack, preserves_flags)) };
    if frame.vector == 14 {
        unsafe { addr_of_mut!(OBSERVED_USER_FAULT).write(true) };
        serial_write(b"NORTHSTAR_USER_PAGE_FAULT task=");
        serial_write_u32(task_id);
        serial_write(b" addr=");
        serial_write_hex(address);
        serial_write(b" error=");
        serial_write_hex(frame.error_code);
        serial_write(b"\r\n");
    } else {
        serial_write(b"NORTHSTAR_USER_EXCEPTION task=");
        serial_write_u32(task_id);
        serial_write(b" vector=");
        serial_write_u32(frame.vector as u32);
        serial_write(b" error=");
        serial_write_hex(frame.error_code);
        serial_write(b"\r\n");
    }
    let fault_code = ((frame.vector as i32) << 16) | (frame.error_code as i32 & 0xffff);
    let result = {
        let kernel = unsafe { kernel_mut() };
        dispatch_from_trap(kernel, task_id, Syscall::FaultSelf { fault_code })
    };
    if !matches!(result, Ok(KernelReply::TaskFaulted(_))) {
        serial_write(b"NORTHSTAR_KERNEL_FAIL could_not_contain_user_fault\r\n");
        exit_qemu(0x11);
    }
    schedule_after_current(frame)
}

#[unsafe(no_mangle)]
extern "C" fn trap_dispatch(frame_ptr: *mut TrapFrame) -> *mut TrapFrame {
    if frame_ptr.is_null() {
        serial_write(b"NORTHSTAR_KERNEL_FAIL null_trap_frame\r\n");
        exit_qemu(0x11);
    }
    let frame = unsafe { &mut *frame_ptr };
    if frame.cs & 3 != 3 {
        serial_write(b"NORTHSTAR_KERNEL_EXCEPTION cpl=0 vector=");
        serial_write_u32(frame.vector as u32);
        serial_write(b" error=");
        serial_write_hex(frame.error_code);
        serial_write(b"\r\n");
        exit_qemu(0x11);
    }
    if current_id() == ROOT_TASK_ID.get() {
        serial_write(b"NORTHSTAR_KERNEL_FAIL user_trap_without_scheduler_task\r\n");
        exit_qemu(0x11);
    }
    match frame.vector {
        IDT_SYSCALL_VECTOR => handle_syscall(frame),
        14 | 13 | 6 | 0 => handle_user_fault(frame),
        vector => {
            serial_write(b"NORTHSTAR_USER_EXCEPTION task=");
            serial_write_u32(current_id());
            serial_write(b" vector=");
            serial_write_u32(vector as u32);
            serial_write(b"\r\n");
            handle_user_fault(frame)
        }
    }
}

fn audit_contains(
    kernel: &Kernel,
    operation: Operation,
    actor: u32,
    target: Option<u32>,
    outcome: Outcome,
) -> bool {
    (0..kernel.audit_count())
        .filter_map(|index| kernel.audit_record(index))
        .any(|record: AuditRecord| {
            record.operation == operation
                && record.actor_task.map(TaskId::get) == Some(actor)
                && record.target_task.map(TaskId::get) == target
                && record.outcome == outcome
        })
}

#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished() -> ! {
    let kernel = unsafe { kernel_mut() };
    let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
    let task_a = kernel.task_record(tasks[0].task_id);
    let task_b = kernel.task_record(tasks[1].task_id);
    let denied = audit_contains(
        kernel,
        Operation::TerminateTask,
        tasks[0].task_id.get(),
        Some(tasks[1].task_id.get()),
        Outcome::Denied,
    );
    let faulted = audit_contains(
        kernel,
        Operation::FaultSelf,
        tasks[0].task_id.get(),
        Some(tasks[0].task_id.get()),
        Outcome::Success,
    );
    let yielded_a = audit_contains(
        kernel,
        Operation::YieldSelf,
        tasks[0].task_id.get(),
        Some(tasks[0].task_id.get()),
        Outcome::Success,
    );
    let exited = audit_contains(
        kernel,
        Operation::ExitSelf,
        tasks[1].task_id.get(),
        Some(tasks[1].task_id.get()),
        Outcome::Success,
    );
    let yielded_b = audit_contains(
        kernel,
        Operation::YieldSelf,
        tasks[1].task_id.get(),
        Some(tasks[1].task_id.get()),
        Outcome::Success,
    );
    let ring3_mask = unsafe { addr_of!(OBSERVED_RING3_MASK).read() };
    let switches = unsafe { addr_of!(OBSERVED_SWITCHES).read() };
    let all_observed = task_a.is_some_and(|task| task.state == TaskState::Faulted)
        && task_b.is_some_and(|task| task.state == TaskState::Exited)
        && denied
        && faulted
        && exited
        && yielded_a
        && yielded_b
        && ring3_mask == 3
        && switches >= 3
        && unsafe { addr_of!(OBSERVED_DENIAL).read() }
        && unsafe { addr_of!(OBSERVED_PRIVATE_WRITE).read() }
        && unsafe { addr_of!(OBSERVED_USER_FAULT).read() };
    if all_observed {
        serial_write(b"NORTHSTAR_TASK_STATES task=2:faulted task=3:exited\r\n");
        serial_write(b"NORTHSTAR_SCHEDULER_EVIDENCE ring3_tasks=2 switches=");
        serial_write_u32(switches);
        serial_write(b" audit_denied=1 audit_yields=2 fault_contained=1\r\n");
        serial_write(b"NORTHSTAR_CPL3_SCHEDULER_OK root_principal=1 root_task=1 syscall_policy=restricted page_isolation=1\r\n");
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_KERNEL_FAIL final_invariant_check\r\n");
    exit_qemu(0x11)
}

#[unsafe(no_mangle)]
extern "C" fn kernel_main() -> ! {
    serial_init();
    let cs: u16;
    unsafe { asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack, preserves_flags)) };
    if cs & 3 != 0 {
        serial_write(b"NORTHSTAR_KERNEL_FAIL entry_not_cpl0\r\n");
        exit_qemu(0x11);
    }

    let mut kernel = Kernel::boot();
    let root_principal = ROOT_PRINCIPAL_ID.get();
    let root_task = kernel.root_task_id();
    let task_a = match root_dispatch(
        &mut kernel,
        Syscall::CreateTask {
            class: TaskClass::UntrustedSkill,
            job_id: 1001,
            run_id: 1,
            session_id: 1,
        },
    ) {
        Ok(KernelReply::TaskCreated(id)) => id,
        _ => {
            serial_write(b"NORTHSTAR_KERNEL_FAIL create_task_a\r\n");
            exit_qemu(0x11);
        }
    };
    let task_b = match root_dispatch(
        &mut kernel,
        Syscall::CreateTask {
            class: TaskClass::UntrustedSkill,
            job_id: 1002,
            run_id: 1,
            session_id: 1,
        },
    ) {
        Ok(KernelReply::TaskCreated(id)) => id,
        _ => {
            serial_write(b"NORTHSTAR_KERNEL_FAIL create_task_b\r\n");
            exit_qemu(0x11);
        }
    };
    if task_a.get() != 2 || task_b.get() != 3 || root_principal != 1 || root_task.get() != 1 {
        serial_write(b"NORTHSTAR_KERNEL_FAIL unexpected_root_or_task_identity\r\n");
        exit_qemu(0x11);
    }
    if !initialize_runtime_tasks(task_a, task_b) {
        serial_write(b"NORTHSTAR_KERNEL_FAIL user_task_image_setup\r\n");
        exit_qemu(0x11);
    }
    install_tss_and_idt();
    if !matches!(
        root_dispatch(&mut kernel, Syscall::StartTask { task_id: task_a }),
        Ok(KernelReply::TaskStarted(_))
    ) {
        serial_write(b"NORTHSTAR_KERNEL_FAIL start_task_a\r\n");
        exit_qemu(0x11);
    }
    unsafe {
        addr_of_mut!(KERNEL).write(MaybeUninit::new(kernel));
        addr_of_mut!(CURRENT_TASK_INDEX).write(0);
        addr_of_mut!(CURRENT_TASK_ID).write(task_a.get());
        let frame = make_initial_frame(0, USER_CODE);
        let runtime = addr_of_mut!(RUNTIME_TASKS).cast::<RuntimeTask>();
        let mut task = runtime.read();
        task.saved_frame = frame;
        runtime.write(task);
        asm!("mov cr3, {}", in(reg) cr3_for_task(0), options(nostack, preserves_flags));
    }

    serial_write(b"NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1\r\n");
    serial_write(b"NORTHSTAR_TASK_CREATE_OK root_principal=1 tasks=2 isolation=per_task_cr3\r\n");
    let first_frame = unsafe { addr_of!(RUNTIME_TASKS).read()[0].saved_frame };
    unsafe { enter_user_frame(first_frame) }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    serial_write(b"NORTHSTAR_KERNEL_PANIC\r\n");
    exit_qemu(0x11);
}
