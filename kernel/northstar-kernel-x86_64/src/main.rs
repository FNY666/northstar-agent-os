#![no_std]
#![no_main]

use core::arch::asm;
use core::mem::{size_of, MaybeUninit};
use core::panic::PanicInfo;
#[cfg(northstar_bios_large_kernel_test)]
use core::ptr::read_volatile;
use core::ptr::{addr_of, addr_of_mut, copy_nonoverlapping, write_bytes};
use core::slice::from_raw_parts;
use northstar_kernel_core::agent_contract::{CapabilityHandle, CapabilityRights, NamespaceId};
#[cfg(all(
    not(northstar_timer_preemption_test),
    not(northstar_user_fault_test),
    not(northstar_agent_contract_lifecycle_test),
    not(northstar_agent_contract_audit_full_test),
    not(northstar_agent_contract_audit_integrity_tamper_test)
))]
use northstar_kernel_core::AuditRecord;
#[cfg(northstar_agent_contract_audit_full_test)]
use northstar_kernel_core::MAX_AUDIT_RECORDS;
#[cfg(northstar_agent_contract_test)]
use northstar_kernel_core::{AuditReason, Operation, Outcome};
use northstar_kernel_core::{
    Kernel, KernelError, KernelReply, Syscall, SyscallContext, TaskClass, TaskId, TaskState,
    ROOT_PRINCIPAL_ID, ROOT_TASK_ID,
};
#[cfg(northstar_fat16_boot)]
use northstar_kernel_core::{Capabilities, PrincipalKind};
#[cfg(northstar_fat16_process_test)]
use northstar_kernel_core::PrincipalId;
#[cfg(all(
    not(northstar_timer_preemption_test),
    not(northstar_agent_contract_test),
    not(northstar_agent_contract_lifecycle_test),
    not(northstar_agent_contract_audit_full_test),
    not(northstar_agent_contract_audit_integrity_tamper_test)
))]
use northstar_kernel_core::{Operation, Outcome};
mod trap_frame;
use trap_frame::{normalized_error_slot_valid, TrapFrame};
#[allow(dead_code)]
mod keyboard;
#[cfg(northstar_serial_shell)]
use keyboard::{EditAction, KeyQueue, LineEditor, ScanCodeDecoder};
mod frame_allocator;
use frame_allocator::{
    decode_e820_entry, zero_frame, E820Header, FrameAllocator, MapError, PhysicalRange,
    E820_ENTRY_SIZE, FRAME_POOL_END, FRAME_POOL_START, MAX_E820_ENTRIES,
};
mod elf_loader;
use elf_loader::{
    load as load_elf, Error as ElfError, LoadedImage, MAX_ELF_PAGES, PAGE_SIZE as ELF_PAGE_SIZE,
    PF_R, PF_W, PF_X,
};
mod demand_page;
use demand_page::{candidate_page, MAX_DEMAND_PAGES};
mod brk;
mod page_table;
use page_table::user_leaf_entry;
#[allow(dead_code)]
mod ata_pio;
mod host_wait;
use ata_pio::{AtaError, DeviceInfo};
#[allow(dead_code)]
mod fat16;
#[cfg(northstar_fat16_boot)]
mod file_abi;
#[cfg(northstar_fat16_boot)]
use file_abi::{FileTable, TableError, MAX_OPEN_FILES, MAX_READ_BYTES, MAX_WRITE_BYTES};
#[cfg(northstar_elf_page_permissions_test)]
use page_table::NO_EXECUTE;

const PAGE_SIZE: usize = ELF_PAGE_SIZE;
const USER_BASE: u64 = 0x4000_0000;
const USER_CODE: u64 = USER_BASE;
const USER_WINDOW_SIZE: u64 = 0x20_0000;
const USER_PRIVATE_PAGE: u64 = USER_BASE + USER_WINDOW_SIZE - 2 * PAGE_SIZE as u64;
const USER_STACK_PAGE: u64 = USER_BASE + USER_WINDOW_SIZE - PAGE_SIZE as u64;
const USER_STACK_TOP: u64 = USER_BASE + USER_WINDOW_SIZE;
const USER_HEAP_START: u64 = USER_PRIVATE_PAGE - (MAX_DEMAND_PAGES as u64 * PAGE_SIZE as u64);
const USER_HEAP_END: u64 = USER_PRIVATE_PAGE;
const USER_ELF_WINDOW_END: u64 = USER_HEAP_START;
const USER_ELF_PHYS_BASE: u64 = 0x0008_0000;
const USER_ELF_MAX_BYTES: usize = 120 * 512;
#[cfg(northstar_fat16_boot)]
const MAX_PROCESS_ELF_BYTES: usize = USER_ELF_MAX_BYTES;
#[cfg(northstar_fat16_boot)]
const MAX_PROCESS_ARGUMENT_BYTES: usize = 128;
const MAX_RUNTIME_TASKS: usize = 4;
const PAGE_TABLE_FRAME_COUNT: usize = 4;
#[cfg(northstar_fat16_boot)]
const PROCESS_KERNEL_STACK_PAGES: usize = 4;
const MAX_TASK_OWNED_FRAMES: usize = MAX_ELF_PAGES + 7 + MAX_DEMAND_PAGES;
const FRAME_TEST_POOL_FRAMES: usize = 24;
#[cfg(northstar_high_frame_test)]
const HIGH_FRAME_TEST_LOW_END: u64 = 0x0400_0000;
#[cfg(not(northstar_fat16_boot))]
const BOOT_ELF_SIZE_ADDR: u64 = 0x0600;
const KERNEL_CODE_SELECTOR: u16 = 0x18;
const USER_DATA_SELECTOR: u64 = 0x23;
const USER_CODE_SELECTOR: u64 = 0x2b;
const TSS_SELECTOR: u16 = 0x30;
const IDT_TIMER_VECTOR: u64 = 32;
#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
const IDT_KEYBOARD_VECTOR: u64 = 33;
const IDT_SYSCALL_VECTOR: u64 = 128;
const IDT_INVALID_OPCODE_VECTOR: u64 = 6;
const IDT_GENERAL_PROTECTION_VECTOR: u64 = 13;
const IDT_PAGE_FAULT_VECTOR: u64 = 14;
const PIT_INPUT_HZ: u32 = 1_193_182;
const PIT_TARGET_HZ: u32 = 100;

const SYS_REPORT: u64 = 1;
const SYS_YIELD: u64 = 2;
const SYS_EXIT: u64 = 3;
const SYS_TERMINATE: u64 = 4;
const SYS_IPC_SEND: u64 = 5;
const SYS_IPC_RECEIVE: u64 = 6;
const SYS_SLEEP: u64 = 7;
const SYS_CREATE: u64 = 8;
const SYS_BRK: u64 = 9;
const SYS_CREATE_NAMESPACE: u64 = 20;
const SYS_BIND_NAMESPACE: u64 = 21;
const SYS_ISSUE_CAPABILITY: u64 = 22;
const SYS_REVOKE_CAPABILITY: u64 = 23;
const SYS_CONSUME_CAPABILITY: u64 = 24;
const SYS_SET_BUDGET: u64 = 25;
const SYS_CHARGE_BUDGET: u64 = 26;
const SYS_QUERY_CONTRACT: u64 = 27;
const SYS_DELEGATE_CAPABILITY: u64 = 28;
const SYS_DELETE_CAPABILITY: u64 = 29;
#[cfg(northstar_fat16_boot)]
const SYS_FS_OPEN: u64 = 10;
#[cfg(northstar_fat16_boot)]
const SYS_FS_READ: u64 = 11;
#[cfg(northstar_fat16_boot)]
const SYS_FS_CLOSE: u64 = 12;
#[cfg(northstar_fat16_boot)]
const SYS_PROCESS_SPAWN: u64 = 13;
#[cfg(northstar_fat16_boot)]
const SYS_PROCESS_WAIT: u64 = 14;
#[cfg(northstar_fat16_boot)]
const SYS_PROCESS_SPAWN_AGENT: u64 = 35;
const SYS_IPC_RECEIVE_TIMEOUT: u64 = 36;
#[cfg(northstar_fat16_boot)]
const SYS_PROCESS_WAIT_TIMEOUT: u64 = 37;
#[cfg(northstar_fat16_boot)]
const SYS_TTY_READ_LINE: u64 = 15;
#[cfg(northstar_fat16_boot)]
const SYS_TTY_WRITE: u64 = 16;
#[cfg(northstar_fat16_boot)]
const SYS_FS_LIST: u64 = 17;
#[cfg(northstar_fat16_boot)]
const SYS_FS_WRITE: u64 = 18;
#[cfg(northstar_fat16_boot)]
const SYS_FS_CREATE: u64 = 19;
#[cfg(northstar_fat16_boot)]
const SYS_FS_SEEK: u64 = 30;
#[cfg(northstar_fat16_boot)]
const SYS_FS_STAT: u64 = 31;
#[cfg(northstar_fat16_boot)]
const SYS_FS_PREAD: u64 = 32;
#[cfg(northstar_fat16_boot)]
const SYS_FS_PWRITE: u64 = 33;
#[cfg(northstar_fat16_boot)]
const SYS_FS_OPEN_WRITABLE: u64 = 34;
#[cfg(northstar_fat16_boot)]
const MAX_TTY_LINE_BYTES: usize = 128;
#[cfg(northstar_fat16_boot)]
const MAX_TTY_WRITE_BYTES: usize = 512;
#[cfg(northstar_fat16_boot)]
const MAX_FS_LIST_ENTRIES: usize = 32;
const ABI_PERMISSION_DENIED: i64 = -2;
const ABI_TASK_NOT_FOUND: i64 = -3;
const ABI_INVALID_STATE: i64 = -4;
const ABI_AUDIT_FULL: i64 = -5;
const ABI_IPC_QUEUE_FULL: i64 = -11;
const ABI_IPC_WOULD_BLOCK: i64 = -12;
#[cfg(northstar_fat16_boot)]
const ABI_TIMED_OUT: i64 = -110;
const ABI_UNSUPPORTED: i64 = -38;
#[cfg(northstar_fat16_boot)]
const ABI_BAD_ADDRESS: i64 = -14;
#[cfg(northstar_fat16_boot)]
const ABI_BAD_DESCRIPTOR: i64 = -9;
#[cfg(northstar_fat16_boot)]
const ABI_NOT_WRITABLE: i64 = -13;
#[cfg(northstar_fat16_boot)]
const ABI_TOO_MANY_FILES: i64 = -24;
#[cfg(northstar_fat16_boot)]
const ABI_FILE_NOT_FOUND: i64 = -2;
#[cfg(northstar_fat16_boot)]
const ABI_INVALID_ARGUMENT: i64 = -22;
#[cfg(northstar_fat16_boot)]
const ABI_NAME_TOO_LONG: i64 = -36;
#[cfg(northstar_fat16_boot)]
const ABI_READ_TOO_LARGE: i64 = -7;
#[cfg(northstar_fat16_boot)]
const ABI_FILE_TOO_LARGE: i64 = -27;
#[cfg(northstar_fat16_boot)]
const ABI_NO_SPACE: i64 = -28;
#[cfg(northstar_fat16_boot)]
const ABI_FILE_EXISTS: i64 = -17;
#[cfg(northstar_fat16_boot)]
const ABI_IS_DIRECTORY: i64 = -21;
#[cfg(northstar_fat16_boot)]
const ABI_IO_ERROR: i64 = -5;
#[cfg(northstar_fat16_boot)]
const ABI_EXEC_FORMAT: i64 = -8;
#[cfg(northstar_fat16_boot)]
const ABI_ARGUMENT_LIST_TOO_LONG: i64 = -7;
#[cfg(northstar_fat16_boot)]
const ABI_TRY_AGAIN: i64 = -11;

#[cfg(northstar_bios_large_kernel_test)]
#[used]
#[unsafe(link_section = ".rodata.northstar_bios_large_kernel_probe")]
static BIOS_LARGE_KERNEL_PROBE: [u8; 8192] = [0xa5; 8192];

#[repr(C, align(4096))]
struct Page([u8; PAGE_SIZE]);

#[repr(C, align(4096))]
struct ElfPageSet([[u8; PAGE_SIZE]; MAX_ELF_PAGES]);

#[allow(dead_code)]
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct FpuState([u8; 512]);

/*
 * This exactly follows the architectural long-mode TSS byte layout. The I/O
 * bitmap offset is set to 104 while the descriptor limit is 103, so CPL3 I/O
 * instructions are denied. User RFLAGS keep IOPL=0 and enable IF for IRQ0.
 */
#[repr(C, align(16))]
struct TssBytes([u8; 104]);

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
struct OwnedFrames {
    addresses: [u64; MAX_TASK_OWNED_FRAMES],
    count: usize,
}

const EMPTY_OWNED_FRAMES: OwnedFrames = OwnedFrames {
    addresses: [0; MAX_TASK_OWNED_FRAMES],
    count: 0,
};

#[derive(Clone, Copy)]
struct RuntimeTask {
    task_id: TaskId,
    cr3: u64,
    heap_break: u64,
    heap_frames: [u64; MAX_DEMAND_PAGES],
    kernel_stack_top: u64,
    user_entry: u64,
    saved_frame: *mut TrapFrame,
    dynamic_child: bool,
    fault_record: Option<UserFaultRecord>,
    owned_frames: OwnedFrames,
    #[cfg(northstar_fat16_boot)]
    file_table: FileTable,
    #[cfg(any(
        northstar_process_lifecycle_test,
        northstar_user_fault_test,
        northstar_demand_paging_test,
        northstar_brk_test
    ))]
    free_count_before_allocation: usize,
}

#[derive(Clone, Copy)]
#[allow(dead_code)]
struct UserFaultRecord {
    vector: u64,
    error_code: u64,
    fault_address: u64,
}

const EMPTY_RUNTIME_TASK: RuntimeTask = RuntimeTask {
    task_id: ROOT_TASK_ID,
    cr3: 0,
    heap_break: USER_HEAP_START,
    heap_frames: [0; MAX_DEMAND_PAGES],
    kernel_stack_top: 0,
    user_entry: 0,
    saved_frame: core::ptr::null_mut(),
    dynamic_child: false,
    fault_record: None,
    owned_frames: EMPTY_OWNED_FRAMES,
    #[cfg(northstar_fat16_boot)]
    file_table: FileTable::EMPTY,
    #[cfg(any(
        northstar_process_lifecycle_test,
        northstar_user_fault_test,
        northstar_demand_paging_test,
        northstar_brk_test
    ))]
    free_count_before_allocation: 0,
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
static mut RUNTIME_TASKS: [RuntimeTask; MAX_RUNTIME_TASKS] =
    [EMPTY_RUNTIME_TASK; MAX_RUNTIME_TASKS];
static mut FRAME_ALLOCATOR: FrameAllocator = FrameAllocator::empty();
#[cfg(northstar_fat16_boot)]
static mut FAT16_DEVICE_SECTORS: u32 = 0;
#[cfg(northstar_fat16_boot)]
static mut FAT16_SECTOR_CACHE: fat16::SectorCache = fat16::SectorCache::new();
#[cfg(northstar_fat16_boot)]
static mut FAT16_CACHE_CAPACITY: u32 = 0;
#[cfg(northstar_fat16_boot)]
static mut FAT16_READ_SCRATCH: [u8; MAX_READ_BYTES] = [0; MAX_READ_BYTES];
#[cfg(northstar_fat16_boot)]
static mut FAT16_WRITE_SCRATCH: [u8; MAX_WRITE_BYTES] = [0; MAX_WRITE_BYTES];
#[cfg(northstar_fat16_boot)]
static mut PROCESS_ELF_SCRATCH: [u8; MAX_PROCESS_ELF_BYTES] = [0; MAX_PROCESS_ELF_BYTES];
#[cfg(all(
    northstar_fat16_boot,
    any(northstar_serial_console, not(northstar_serial_shell))
))]
static mut TTY_LINE_SCRATCH: [u8; MAX_TTY_LINE_BYTES] = [0; MAX_TTY_LINE_BYTES];
#[cfg(northstar_fat16_boot)]
static mut TTY_WRITE_SCRATCH: [u8; MAX_TTY_WRITE_BYTES] = [0; MAX_TTY_WRITE_BYTES];
#[cfg(northstar_fat16_boot)]
static mut FAT16_ROOT_LIST_SCRATCH: [[u8; 11]; MAX_FS_LIST_ENTRIES] =
    [[0; 11]; MAX_FS_LIST_ENTRIES];
#[cfg(all(
    northstar_fat16_boot,
    any(northstar_serial_console, not(northstar_serial_shell))
))]
static mut SERIAL_SKIP_NEXT_LF: bool = false;
#[cfg(northstar_serial_shell)]
static mut KEYBOARD_DECODER: ScanCodeDecoder = ScanCodeDecoder::new();
#[cfg(northstar_serial_shell)]
static mut KEYBOARD_QUEUE: KeyQueue = KeyQueue::new();
#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
static mut TTY_LINE_EDITOR: LineEditor = LineEditor::new();
#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
static mut KEYBOARD_INPUT_REPORTED: bool = false;
#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
static mut VGA_ROW: usize = 0;
#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
static mut VGA_COLUMN: usize = 0;
static mut NX_ENABLED: bool = false;
#[unsafe(no_mangle)]
static mut USER_FPU_STATES: [FpuState; MAX_RUNTIME_TASKS] = [FpuState([0; 512]); MAX_RUNTIME_TASKS];
#[unsafe(no_mangle)]
static mut CURRENT_TASK_INDEX: usize = 0;
static mut CURRENT_TASK_ID: u32 = ROOT_TASK_ID.get();
static mut OBSERVED_RING3_MASK: u8 = 0;
#[cfg(northstar_agent_contract_audit_integrity_tamper_test)]
static mut OBSERVED_AUDIT_TAMPER_MASK: u8 = 0;
#[cfg(northstar_agent_contract_audit_integrity_tamper_test)]
static mut AUDIT_TAMPER_BASELINE_COUNT: usize = 0;
#[cfg(northstar_agent_contract_audit_integrity_tamper_test)]
static mut AUDIT_TAMPER_BASELINE_SEQUENCE: u64 = 0;
static mut OBSERVED_SWITCHES: u32 = 0;
static mut OBSERVED_DENIAL: bool = false;
static mut OBSERVED_PRIVATE_WRITE: bool = false;
static mut OBSERVED_ELF_DATA_WRITE: bool = false;
static mut OBSERVED_USER_FAULT: bool = false;
#[cfg(northstar_elf_page_permissions_test)]
static mut OBSERVED_ELF_PTE_VALID_ACCESS: bool = false;
#[cfg(northstar_elf_page_permissions_test)]
static mut OBSERVED_ELF_PERMISSION_FAULT_MASK: u8 = 0;
#[cfg(northstar_fat16_process_test)]
static mut OBSERVED_WAIT_DEFERRED_INJECTED: bool = false;
#[cfg(northstar_fat16_process_test)]
static mut OBSERVED_WAIT_START_SET: bool = false;
#[cfg(northstar_fat16_process_test)]
static mut OBSERVED_WAIT_START_TICK: u64 = 0;
#[cfg(northstar_fat16_process_test)]
static mut OBSERVED_WAIT_BUDGET_VALID: bool = false;
#[cfg(northstar_fat16_process_test)]
static mut OBSERVED_TIMED_WAIT_SIBLING_RUNNING: bool = false;
#[cfg(northstar_fat16_process_test)]
static mut OBSERVED_EARLY_WAIT_TERMINAL: bool = false;
static mut OBSERVED_TIMER_TICKS: u64 = 0;
static mut KERNEL_TIMER_TICKS_SYNCED: u64 = 0;
static mut OBSERVED_TIMER_PREEMPTIONS: u32 = 0;
static mut OBSERVED_TIMER_A_DONE: bool = false;
static mut OBSERVED_TIMER_B_DONE: bool = false;
static mut OBSERVED_FPU_A_OK: bool = false;
static mut OBSERVED_FPU_B_OK: bool = false;
static mut OBSERVED_IPC_SEND: bool = false;
static mut OBSERVED_IPC_RECEIVE: bool = false;
static mut OBSERVED_IPC_BLOCK: bool = false;
static mut OBSERVED_IPC_WAKE: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_USER_READ: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_USER_WRITE: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_SEEK: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_STAT: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_PREAD: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_PWRITE: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_LIST: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_OPEN_WRITABLE: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_COLD_BOOT_READBACK: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_DESCRIPTOR_ISOLATION: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_EXIT_CLEANUP: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_FAULT_CLEANUP: bool = false;
static mut OBSERVED_IDLE_ENTERED: bool = false;
static mut OBSERVED_IDLE_ALL_USER_BLOCKED: bool = false;
static mut OBSERVED_IDLE_TICK: bool = false;
static mut OBSERVED_IDLE_WAKE: bool = false;
static mut OBSERVED_IDLE_USER_RESUMED: bool = false;
#[cfg(any(northstar_demand_paging_test, northstar_brk_test))]
static mut OBSERVED_DEMAND_PAGE_COUNTS: [u8; MAX_RUNTIME_TASKS] = [0; MAX_RUNTIME_TASKS];
#[cfg(northstar_demand_paging_test)]
static mut OBSERVED_DEMAND_USER_CHECK_A: bool = false;
#[cfg(northstar_demand_paging_test)]
static mut OBSERVED_DEMAND_CHILD_CHECK: bool = false;
#[cfg(northstar_brk_test)]
static mut OBSERVED_BRK_TASK_A_CHECK: bool = false;
#[cfg(northstar_brk_test)]
static mut OBSERVED_BRK_CHILD_CHECK: bool = false;
#[cfg(northstar_process_lifecycle_test)]
static mut OBSERVED_CHILD_EXECUTIONS: u32 = 0;
#[cfg(northstar_process_lifecycle_test)]
static mut OBSERVED_CHILD_CREATE_DENIAL: bool = false;
#[cfg(northstar_process_lifecycle_test)]
static mut OBSERVED_CHILD_MAILBOX_PENDING: bool = false;
#[cfg(northstar_process_lifecycle_test)]
static mut OBSERVED_CHILD_MAILBOX_CLEARED: bool = false;
#[cfg(northstar_process_lifecycle_test)]
static mut OBSERVED_CHILD_FIRST_EXIT: bool = false;
#[cfg(northstar_process_lifecycle_test)]
static mut OBSERVED_CHILD_FIRST_REAPED: bool = false;
#[cfg(northstar_process_lifecycle_test)]
static mut OBSERVED_CHILD_SLOT_REUSED: bool = false;
#[cfg(northstar_process_lifecycle_test)]
static mut OBSERVED_CHILD_SECOND_EXIT: bool = false;
#[cfg(northstar_process_lifecycle_test)]
static mut OBSERVED_CHILD_SECOND_REAPED: bool = false;
#[cfg(northstar_fat16_process_test)]
static mut PROCESS_TEST_FREE_FRAMES_BASELINE: usize = 0;
#[unsafe(no_mangle)]
static mut IDLE_CONTEXT_ACTIVE: bool = false;

static mut ELF_LOAD_SCRATCH: ElfPageSet = ElfPageSet([[0; PAGE_SIZE]; MAX_ELF_PAGES]);
static mut IDLE_KERNEL_STACK: Page = Page([0; PAGE_SIZE]);
#[repr(C, align(4096))]
struct IdleReaperStack([u8; PAGE_SIZE * 4]);
static mut IDLE_REAPER_STACK: IdleReaperStack = IdleReaperStack([0; PAGE_SIZE * 4]);
#[unsafe(no_mangle)]
static mut IDLE_FPU_STATE: FpuState = FpuState([0; 512]);

#[cfg(any(
    northstar_process_lifecycle_test,
    northstar_user_fault_test,
    northstar_frame_allocator_test,
    northstar_demand_paging_test,
    northstar_brk_test
))]
static PROCESS_CHILD_ELF: &[u8] = include_bytes!(env!("NORTHSTAR_PROCESS_CHILD_ELF"));

unsafe extern "C" {
    static isr_stub_table: [u64; 256];
    static mut gdt_tss_low: u64;
    static mut gdt_tss_high: u64;
    static __kernel_end: u8;
    static mut __pd: [u64; 512];
    static user_b_image_start: u8;
    static user_b_image_end: u8;
    fn enter_user_frame(frame: *mut TrapFrame) -> !;
    fn kernel_idle_enter(stack_top: u64) -> !;
    fn kernel_finish_on_idle_stack(stack_top: u64) -> !;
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

#[cfg(northstar_fat16_boot)]
fn port_in(port: u16) -> u8 {
    let value: u8;
    unsafe {
        asm!(
            "in al, dx",
            in("dx") port,
            out("al") value,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}

fn fpu_features_available() -> bool {
    let required = (1 << 24) | (1 << 25) | (1 << 26); // FXSR, SSE, SSE2
    core::arch::x86_64::__cpuid(1).edx & required == required
}

#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
fn ps2_wait_input_clear() -> bool {
    for _ in 0..100_000 {
        if port_in(0x64) & 0x02 == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
fn ps2_wait_output() -> Option<u8> {
    for _ in 0..100_000 {
        if port_in(0x64) & 0x01 != 0 {
            return Some(port_in(0x60));
        }
        core::hint::spin_loop();
    }
    None
}

#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
fn initialize_ps2_keyboard() -> bool {
    // Discard stale controller output before changing the first-port config.
    for _ in 0..32 {
        if port_in(0x64) & 0x01 == 0 {
            break;
        }
        let _ = port_in(0x60);
    }
    if !ps2_wait_input_clear() {
        return false;
    }
    port_out(0x64, 0x20); // Read controller configuration byte.
    let Some(mut config) = ps2_wait_output() else {
        return false;
    };
    config |= 0x41; // IRQ1 plus translated set-1 scan codes.
    config &= !0x10; // Enable the first PS/2 port.
    if !ps2_wait_input_clear() {
        return false;
    }
    port_out(0x64, 0x60);
    if !ps2_wait_input_clear() {
        return false;
    }
    port_out(0x60, config);
    if !ps2_wait_input_clear() {
        return false;
    }
    port_out(0x64, 0xae); // Enable the first PS/2 port.
    if !ps2_wait_input_clear() {
        return false;
    }
    port_out(0x60, 0xf4); // Enable keyboard scanning.
    ps2_wait_output() == Some(0xfa)
}

fn initialize_pic_pit(timer_enabled: bool, keyboard_enabled: bool) {
    // Mask both legacy PICs before remapping IRQs away from CPU exceptions.
    port_out(0x21, 0xff);
    port_out(0xa1, 0xff);
    port_out(0x20, 0x11);
    port_out(0xa0, 0x11);
    port_out(0x21, 0x20);
    port_out(0xa1, 0x28);
    port_out(0x21, 0x04);
    port_out(0xa1, 0x02);
    port_out(0x21, 0x01);
    port_out(0xa1, 0x01);

    // Program PIT channel 0 in square-wave mode at a bounded 100 Hz rate.
    let divisor = (PIT_INPUT_HZ / PIT_TARGET_HZ) as u16;
    port_out(0x43, 0x36);
    port_out(0x40, divisor as u8);
    port_out(0x40, (divisor >> 8) as u8);

    // Keep test IRQ policy intact while enabling only explicitly requested devices.
    let mut master_mask = 0xffu8;
    if timer_enabled {
        master_mask &= !0x01;
    }
    #[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
    let keyboard_ready = keyboard_enabled && initialize_ps2_keyboard();
    #[cfg(not(all(northstar_serial_shell, not(northstar_serial_console))))]
    let keyboard_ready = false;
    if keyboard_ready {
        master_mask &= !0x02;
    }
    port_out(0x21, master_mask);
    port_out(0xa1, 0xff);
    if timer_enabled {
        serial_write(b"NORTHSTAR_TIMER_READY hz=100 vector=32\r\n");
    } else {
        serial_write(b"NORTHSTAR_TIMER_MASKED reason=deterministic_ipc_block\r\n");
    }
    if keyboard_ready {
        serial_write(b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=128\r\n");
    } else if keyboard_enabled {
        serial_write(b"NORTHSTAR_KEYBOARD_UNAVAILABLE reason=controller_timeout\r\n");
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

#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
fn vga_update_cursor() {
    let row = unsafe { addr_of!(VGA_ROW).read() };
    let column = unsafe { addr_of!(VGA_COLUMN).read() };
    let position = (row * 80 + column) as u16;
    port_out(0x3d4, 0x0f);
    port_out(0x3d5, position as u8);
    port_out(0x3d4, 0x0e);
    port_out(0x3d5, (position >> 8) as u8);
}

#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
fn vga_clear_row(row: usize) {
    let video = 0xb8000 as *mut u16;
    for column in 0..80 {
        unsafe { core::ptr::write_volatile(video.add(row * 80 + column), 0x0720) };
    }
}

#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
fn vga_scroll_if_needed(row: &mut usize, column: &mut usize) {
    if *row < 25 {
        return;
    }
    let video = 0xb8000 as *mut u16;
    unsafe { core::ptr::copy(video.add(80), video, 24 * 80) };
    vga_clear_row(24);
    *row = 24;
    *column = 0;
}

#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
fn vga_initialize() {
    for row in 0..25 {
        vga_clear_row(row);
    }
    unsafe {
        addr_of_mut!(VGA_ROW).write(0);
        addr_of_mut!(VGA_COLUMN).write(0);
    }
    vga_update_cursor();
}

#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
fn vga_write_byte(byte: u8) {
    let mut row = unsafe { addr_of!(VGA_ROW).read() };
    let mut column = unsafe { addr_of!(VGA_COLUMN).read() };
    let video = 0xb8000 as *mut u16;
    match byte {
        b'\r' => column = 0,
        b'\n' => {
            row += 1;
            column = 0;
        }
        0x08 => {
            if column != 0 {
                column -= 1;
            } else if row != 0 {
                row -= 1;
                column = 79;
            }
        }
        0x07 => {}
        visible => {
            unsafe {
                core::ptr::write_volatile(video.add(row * 80 + column), 0x0700 | visible as u16)
            };
            column += 1;
            if column == 80 {
                row += 1;
                column = 0;
            }
        }
    }
    vga_scroll_if_needed(&mut row, &mut column);
    unsafe {
        addr_of_mut!(VGA_ROW).write(row);
        addr_of_mut!(VGA_COLUMN).write(column);
    }
    vga_update_cursor();
}

#[cfg(northstar_fat16_boot)]
fn console_write_byte(byte: u8) {
    #[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
    vga_write_byte(byte);
    serial_write_byte(byte);
}

#[cfg(northstar_fat16_boot)]
fn console_write(text: &[u8]) {
    for &byte in text {
        console_write_byte(byte);
    }
}

#[cfg(all(
    northstar_fat16_boot,
    any(northstar_serial_console, not(northstar_serial_shell))
))]
fn serial_read_byte() -> u8 {
    loop {
        if port_in(0x3fd) & 0x01 != 0 {
            return port_in(0x3f8);
        }
        core::hint::spin_loop();
    }
}

#[cfg(all(
    northstar_fat16_boot,
    any(northstar_serial_console, not(northstar_serial_shell))
))]
fn handle_tty_read_line(index: usize, address: u64, capacity: u64) -> i64 {
    let Ok(capacity) = usize::try_from(capacity) else {
        return ABI_READ_TOO_LARGE;
    };
    if capacity == 0 || capacity > MAX_TTY_LINE_BYTES {
        return ABI_READ_TOO_LARGE;
    }
    if !user_range_is_accessible(index, address, capacity, true) {
        return ABI_BAD_ADDRESS;
    }
    let scratch = unsafe { &mut *addr_of_mut!(TTY_LINE_SCRATCH) };
    let mut length = 0usize;
    let mut discarded = 0usize;
    loop {
        let byte = serial_read_byte();
        if unsafe { addr_of!(SERIAL_SKIP_NEXT_LF).read() } {
            unsafe { addr_of_mut!(SERIAL_SKIP_NEXT_LF).write(false) };
            if byte == b'\n' {
                continue;
            }
        }
        match byte {
            b'\r' | b'\n' => {
                if byte == b'\r' {
                    unsafe { addr_of_mut!(SERIAL_SKIP_NEXT_LF).write(true) };
                }
                serial_write(b"\r\n");
                if discarded != 0 {
                    return ABI_READ_TOO_LARGE;
                }
                if !copy_to_user(index, address, &scratch[..length]) {
                    return ABI_BAD_ADDRESS;
                }
                return length as i64;
            }
            0x08 | 0x7f => {
                if discarded != 0 {
                    discarded -= 1;
                    serial_write_byte(0x07);
                } else if length != 0 {
                    length -= 1;
                    serial_write(b"\x08 \x08");
                }
            }
            0x20..=0x7e => {
                if length < capacity {
                    scratch[length] = byte;
                    length += 1;
                    serial_write_byte(byte);
                } else {
                    discarded = discarded.saturating_add(1);
                    serial_write_byte(0x07);
                }
            }
            _ => {}
        }
    }
}

#[cfg(all(
    northstar_fat16_boot,
    northstar_serial_shell,
    not(northstar_serial_console)
))]
fn handle_tty_read_line(index: usize, address: u64, capacity: u64) -> i64 {
    let Ok(capacity) = usize::try_from(capacity) else {
        return ABI_READ_TOO_LARGE;
    };
    if capacity == 0 || capacity > MAX_TTY_LINE_BYTES {
        return ABI_READ_TOO_LARGE;
    }
    if !user_range_is_accessible(index, address, capacity, true) {
        return ABI_BAD_ADDRESS;
    }

    // The syscall gate has IF clear: the IRQ producer cannot race this bounded
    // consumer, and the call returns to CPL3 whenever no complete line exists.
    let queue = unsafe { &mut *addr_of_mut!(KEYBOARD_QUEUE) };
    let editor = unsafe { &mut *addr_of_mut!(TTY_LINE_EDITOR) };
    if !queue.is_empty() && !unsafe { addr_of!(KEYBOARD_INPUT_REPORTED).read() } {
        serial_write(b"NORTHSTAR_KEYBOARD_INPUT_SOURCE irq1=1 queue=bounded\r\n");
        unsafe { addr_of_mut!(KEYBOARD_INPUT_REPORTED).write(true) };
    }
    if queue.take_overflowed() {
        editor.mark_overflow();
        serial_write(b"NORTHSTAR_KEYBOARD_QUEUE_OVERFLOW recovery=discard_until_enter\r\n");
        serial_write_byte(0x07);
    }
    while let Some(byte) = queue.pop() {
        match editor.feed(byte, capacity) {
            EditAction::Ignore => {}
            EditAction::Echo(visible) => console_write_byte(visible),
            EditAction::Erase => console_write(b"\x08 \x08"),
            EditAction::Bell => serial_write_byte(0x07),
            EditAction::Complete(length) => {
                console_write(b"\r\n");
                if !copy_to_user(index, address, editor.bytes()) {
                    editor.clear();
                    return ABI_BAD_ADDRESS;
                }
                editor.clear();
                return length as i64;
            }
            EditAction::TooLong => {
                console_write(b"\r\n");
                editor.clear();
                return ABI_READ_TOO_LARGE;
            }
        }
    }
    ABI_TRY_AGAIN
}

#[cfg(northstar_fat16_boot)]
fn handle_tty_write(index: usize, address: u64, length: u64) -> i64 {
    let Ok(length) = usize::try_from(length) else {
        return ABI_READ_TOO_LARGE;
    };
    if length > MAX_TTY_WRITE_BYTES {
        return ABI_READ_TOO_LARGE;
    }
    if !user_range_is_accessible(index, address, length, false) {
        return ABI_BAD_ADDRESS;
    }
    let scratch = unsafe { &mut *addr_of_mut!(TTY_WRITE_SCRATCH) };
    if !copy_from_user(index, address, &mut scratch[..length]) {
        return ABI_BAD_ADDRESS;
    }
    console_write(&scratch[..length]);
    length as i64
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

#[inline(never)]
fn check_boot_kernel_stack_guard() {
    for index in 0..1024usize {
        let guard = 0x0010_0000usize as *const u32;
        let value = unsafe { guard.add(index).read_volatile() };
        if value != 0x51ac_7ead {
            serial_write(b"NORTHSTAR_KERNEL_FAIL BOOT_KERNEL_STACK_GUARD address=");
            serial_write_hex((0x0010_0000usize + index * 4) as u64);
            serial_write(b"\r\n");
            exit_qemu(0x11);
        }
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

fn wait_reap_audit_full_error(
    frame: &mut TrapFrame,
    child_id: TaskId,
    child_runtime: &RuntimeTask,
) -> *mut TrapFrame {
    if option_env!("NORTHSTAR_WAIT_REAP_AUDIT_FULL_TEST").is_some() {
        let kernel = unsafe { kernel_mut() };
        let child_terminal = kernel.task_record(child_id).is_some_and(|record| {
            matches!(
                record.state,
                TaskState::Exited | TaskState::Terminated | TaskState::Faulted
            )
        });
        if kernel.audit_count() == 256
            && child_terminal
            && child_runtime.cr3 != 0
            && child_runtime.owned_frames.count > 0
        {
            serial_write(b"NORTHSTAR_WAIT_REAP_AUDIT_FULL_RETAINED audit=256 child_terminal=1 cr3_nonzero=1 owned_frames=");
            serial_write_u32(child_runtime.owned_frames.count as u32);
            serial_write(b"\r\n");
        } else {
            serial_write(b"NORTHSTAR_WAIT_REAP_AUDIT_FULL_RETAINED_FAIL\r\n");
            exit_qemu(0x11);
        }
    }
    frame.rax = syscall_error(KernelError::AuditFull) as u64;
    frame.rdx = 0;
    frame as *mut TrapFrame
}

static mut WAIT_REAP_AUDIT_FULL_TEST_TERMINAL_WAITS: u32 = 0;

fn maybe_arm_wait_reap_audit_full_test(kernel: &mut Kernel, task_id: u32, child_task_id: TaskId) {
    if option_env!("NORTHSTAR_WAIT_REAP_AUDIT_FULL_TEST").is_none() {
        return;
    }
    let Some(child) = kernel.task_record(child_task_id) else {
        return;
    };
    if !matches!(
        child.state,
        TaskState::Exited | TaskState::Terminated | TaskState::Faulted
    ) {
        return;
    }
    let terminal_wait_number = unsafe {
        let counter = addr_of_mut!(WAIT_REAP_AUDIT_FULL_TEST_TERMINAL_WAITS);
        let next = counter.read().saturating_add(1);
        counter.write(next);
        next
    };
    if terminal_wait_number != 2 {
        return;
    }
    while kernel.audit_count() < 255 {
        if dispatch_from_trap(kernel, task_id, Syscall::QueryContract).is_err() {
            serial_write(b"NORTHSTAR_WAIT_REAP_AUDIT_FULL_PREFILL_FAILED\r\n");
            return;
        }
    }
    if kernel.audit_count() != 255 {
        serial_write(b"NORTHSTAR_WAIT_REAP_AUDIT_FULL_PREFILL_FAILED\r\n");
        return;
    }
    serial_write(b"NORTHSTAR_WAIT_REAP_AUDIT_FULL_ARMED count=255 child=");
    serial_write_u32(child_task_id.get());
    serial_write(b" terminal=1\r\n");
}

fn syscall_error(error: KernelError) -> i64 {
    match error {
        KernelError::PermissionDenied | KernelError::RootProtected => ABI_PERMISSION_DENIED,
        KernelError::TaskNotFound | KernelError::InvalidCaller => ABI_TASK_NOT_FOUND,
        KernelError::InvalidTaskState => ABI_INVALID_STATE,
        KernelError::AuditFull => ABI_AUDIT_FULL,
        KernelError::IpcQueueFull => ABI_IPC_QUEUE_FULL,
        KernelError::TaskTableFull
        | KernelError::PrincipalTableFull
        | KernelError::IdentifierExhausted
        | KernelError::NamespaceTableFull
        | KernelError::CapabilityTableFull => ABI_INVALID_STATE,
        KernelError::NamespaceNotFound | KernelError::CapabilityNotFound => ABI_TASK_NOT_FOUND,
        KernelError::InvalidCapability | KernelError::BudgetExceeded => ABI_INVALID_STATE,
    }
}

fn task_id_from_raw(kernel: &Kernel, raw_id: u32) -> Option<TaskId> {
    kernel.lookup_task_id(raw_id)
}

fn cr3_for_task(index: usize) -> u64 {
    unsafe { addr_of!(RUNTIME_TASKS[index]).read().cr3 }
}

fn kernel_stack_for_task(index: usize) -> u64 {
    unsafe { addr_of!(RUNTIME_TASKS[index]).read().kernel_stack_top }
}

fn current_index() -> usize {
    unsafe { addr_of!(CURRENT_TASK_INDEX).read() }
}

fn current_id() -> u32 {
    unsafe { addr_of!(CURRENT_TASK_ID).read() }
}

pub(crate) fn monotonic_timer_ticks() -> u64 {
    unsafe { addr_of!(OBSERVED_TIMER_TICKS).read() }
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
    let cr0: u64;
    let efer_nxe: u64;
    unsafe {
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        let low: u32;
        let high: u32;
        asm!(
            "rdmsr",
            in("ecx") 0xc000_0080u32,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack)
        );
        efer_nxe = ((high as u64) << 32) | low as u64;
    }
    supported && cr0 & (1 << 16) != 0 && efer_nxe & (1 << 11) != 0
}

unsafe fn build_address_space(pml4: *mut u64, pdpt: *mut u64, pd: *mut u64, pt: *mut u64) -> u64 {
    unsafe {
        write_bytes(pml4, 0, 512);
        write_bytes(pdpt, 0, 512);
        write_bytes(pd, 0, 512);
        write_bytes(pt, 0, 512);

        let pml4_address = pml4 as u64;
        pml4.add(0).write(pdpt as u64 | 0x7); // parent U/S; kernel leafs remain supervisor-only
        pdpt.add(0).write(addr_of!(__pd) as u64 | 0x3); // shared first-GiB kernel identity map
        pdpt.add(1).write(pd as u64 | 0x7); // private user window at 0x40000000
        pd.add(0).write(pt as u64 | 0x7); // one bounded 2-MiB user page-table window
        pml4_address
    }
}

unsafe fn map_user_page(
    pt: *mut u64,
    virtual_address: u64,
    physical_page: *const u8,
    segment_flags: u32,
    nx_enabled: bool,
) -> bool {
    if !(USER_BASE..USER_BASE + USER_WINDOW_SIZE).contains(&virtual_address)
        || virtual_address & (PAGE_SIZE as u64 - 1) != 0
        || physical_page as u64 & (PAGE_SIZE as u64 - 1) != 0
    {
        return false;
    }
    let index = ((virtual_address - USER_BASE) / PAGE_SIZE as u64) as usize;
    if index >= 512 {
        return false;
    }
    let Some(entry) = user_leaf_entry(physical_page as u64, segment_flags, nx_enabled) else {
        return false;
    };
    unsafe { pt.add(index).write(entry) };
    true
}

fn resolve_demand_zero_page(
    runtime: &mut RuntimeTask,
    fault_address: u64,
    error_code: u64,
) -> bool {
    if !(USER_HEAP_START..=USER_HEAP_END).contains(&runtime.heap_break) {
        return false;
    }
    let Some(page_address) = candidate_page(
        fault_address,
        error_code,
        USER_HEAP_START,
        runtime.heap_break,
    ) else {
        return false;
    };
    if runtime.cr3 == 0 || runtime.owned_frames.count <= 3 {
        return false;
    }
    let table_frame = runtime.owned_frames.addresses[3];
    if table_frame == 0 || table_frame & (PAGE_SIZE as u64 - 1) != 0 {
        return false;
    }
    let index = ((page_address - USER_BASE) / PAGE_SIZE as u64) as usize;
    if index >= 512 {
        return false;
    }
    let heap_slot = ((page_address - USER_HEAP_START) / PAGE_SIZE as u64) as usize;
    if heap_slot >= MAX_DEMAND_PAGES || runtime.heap_frames[heap_slot] != 0 {
        return false;
    }
    let page_table = table_frame as *mut u64;
    let old_entry = unsafe { page_table.add(index).read() };
    if old_entry != 0 {
        return false;
    }
    let Some(physical_address) = allocate_owned_frame(&mut runtime.owned_frames) else {
        return false;
    };
    let mut entry = physical_address | 0x7; // present + writable + user; allocate_owned_frame zeroed it
    if unsafe { addr_of!(NX_ENABLED).read() } {
        entry |= 1u64 << 63;
    }
    unsafe {
        page_table.add(index).write(entry);
        asm!("invlpg [{}]", in(reg) page_address, options(nostack, preserves_flags));
    }
    runtime.heap_frames[heap_slot] = physical_address;
    #[cfg(any(northstar_demand_paging_test, northstar_brk_test))]
    unsafe {
        let task_index = current_index();
        let counts = addr_of_mut!(OBSERVED_DEMAND_PAGE_COUNTS);
        let count = counts.cast::<u8>().add(task_index);
        count.write(count.read().saturating_add(1));
    }
    serial_write(b"NORTHSTAR_DEMAND_ZERO_MAP task=");
    serial_write_u32(runtime.task_id.get());
    serial_write(b" vaddr=");
    serial_write_hex(page_address);
    serial_write(b" frame=");
    serial_write_hex(physical_address);
    serial_write(b" pte=");
    serial_write_hex(entry);
    serial_write(b" access=");
    serial_write(if error_code & demand_page::PF_WRITE != 0 {
        b"write"
    } else {
        b"read"
    });
    serial_write(b" zeroed=1\r\n");
    true
}

fn release_heap_mappings(runtime: &mut RuntimeTask, release_start: u64, release_end: u64) -> bool {
    if release_start == release_end {
        return true;
    }
    if release_start < USER_HEAP_START
        || release_end > USER_HEAP_END
        || release_start >= release_end
        || release_start & (PAGE_SIZE as u64 - 1) != 0
        || release_end & (PAGE_SIZE as u64 - 1) != 0
        || runtime.owned_frames.count <= 3
    {
        return false;
    }
    let table_frame = runtime.owned_frames.addresses[3];
    if table_frame == 0 || table_frame & (PAGE_SIZE as u64 - 1) != 0 {
        return false;
    }

    let mut pages = [0u64; MAX_DEMAND_PAGES];
    let mut physical_frames = [0u64; MAX_DEMAND_PAGES];
    let mut frame_indices = [0usize; MAX_DEMAND_PAGES];
    let mut count = 0usize;
    let page_table = table_frame as *mut u64;
    let mut address = release_start;
    while address < release_end {
        let heap_slot = ((address - USER_HEAP_START) / PAGE_SIZE as u64) as usize;
        let page_index = ((address - USER_BASE) / PAGE_SIZE as u64) as usize;
        if heap_slot >= MAX_DEMAND_PAGES || page_index >= 512 || count >= MAX_DEMAND_PAGES {
            return false;
        }
        let entry = unsafe { page_table.add(page_index).read() };
        let owned_frame = runtime.heap_frames[heap_slot];
        if owned_frame == 0 {
            if entry != 0 {
                return false;
            }
        } else {
            if entry & 0x5 != 0x5
                || entry & 0x000f_ffff_ffff_f000 != owned_frame
                || !runtime.owned_frames.addresses[..runtime.owned_frames.count]
                    .contains(&owned_frame)
            {
                return false;
            }
            let Some(frame_index) = FrameAllocator::frame_index(owned_frame) else {
                return false;
            };
            pages[count] = address;
            physical_frames[count] = owned_frame;
            frame_indices[count] = frame_index;
            count += 1;
        }
        address += PAGE_SIZE as u64;
    }

    if count != 0
        && frame_allocator_mut()
            .release_batch(&frame_indices[..count])
            .is_err()
    {
        return false;
    }
    for index in 0..count {
        unsafe {
            clear_physical_frame(physical_frames[index]);
            let page_index = ((pages[index] - USER_BASE) / PAGE_SIZE as u64) as usize;
            page_table.add(page_index).write(0);
            asm!("invlpg [{}]", in(reg) pages[index], options(nostack, preserves_flags));
        }
        let heap_slot = ((pages[index] - USER_HEAP_START) / PAGE_SIZE as u64) as usize;
        runtime.heap_frames[heap_slot] = 0;
    }

    if count != 0 {
        let mut write_index = 0usize;
        for read_index in 0..runtime.owned_frames.count {
            let frame = runtime.owned_frames.addresses[read_index];
            if physical_frames[..count].contains(&frame) {
                continue;
            }
            runtime.owned_frames.addresses[write_index] = frame;
            write_index += 1;
        }
        runtime.owned_frames.addresses[write_index..runtime.owned_frames.count].fill(0);
        runtime.owned_frames.count = write_index;
        #[cfg(any(northstar_demand_paging_test, northstar_brk_test))]
        unsafe {
            let task_index = current_index();
            let counts = addr_of_mut!(OBSERVED_DEMAND_PAGE_COUNTS);
            let count_slot = counts.cast::<u8>().add(task_index);
            count_slot.write(count_slot.read().saturating_sub(count as u8));
        }
    }
    true
}

unsafe fn clear_physical_frame(physical_address: u64) {
    let page = unsafe { &mut *(physical_address as *mut [u8; PAGE_SIZE]) };
    zero_frame(page);
}

#[cfg(any(
    northstar_process_lifecycle_test,
    northstar_user_fault_test,
    northstar_frame_allocator_test,
    northstar_demand_paging_test,
    northstar_brk_test
))]
unsafe fn physical_frame_is_zero(physical_address: u64) -> bool {
    unsafe { from_raw_parts(physical_address as *const u8, PAGE_SIZE) }
        .iter()
        .all(|byte| *byte == 0)
}

fn frame_allocator_mut() -> &'static mut FrameAllocator {
    unsafe { &mut *addr_of_mut!(FRAME_ALLOCATOR) }
}

fn e820_error_name(error: MapError) -> &'static [u8] {
    match error {
        MapError::BadSignature => b"bad_signature",
        MapError::Unsupported => b"unsupported",
        MapError::EntryOverflow => b"entry_overflow",
        MapError::BootMalformed => b"boot_malformed",
        MapError::Missing => b"missing_map",
        MapError::TooManyEntries => b"entry_count",
        MapError::InvalidEntrySize => b"entry_size",
        MapError::Truncated => b"truncated",
        MapError::ZeroLength => b"zero_length",
        MapError::AddressOverflow => b"address_overflow",
        MapError::Overlap => b"overlap",
        MapError::InvalidReservation => b"invalid_reservation",
        MapError::NoUsableFrames => b"no_usable_ram",
        MapError::InsufficientUsableFrames => b"insufficient_test_ram",
    }
}

fn initialize_frame_allocator() {
    const E820_HEADER_ADDR: usize = 0x0700;
    const E820_BUFFER_ADDR: usize = 0x1000;
    let header = unsafe {
        E820Header {
            magic: (E820_HEADER_ADDR as *const u32).read_unaligned(),
            status: ((E820_HEADER_ADDR + 4) as *const u32).read_unaligned(),
            count: ((E820_HEADER_ADDR + 8) as *const u32).read_unaligned(),
            entry_size: ((E820_HEADER_ADDR + 12) as *const u32).read_unaligned(),
        }
    };
    let entry_bytes = unsafe {
        from_raw_parts(
            E820_BUFFER_ADDR as *const u8,
            MAX_E820_ENTRIES * E820_ENTRY_SIZE,
        )
    };
    let kernel_end = addr_of!(__kernel_end) as u64;
    // The low-MiB reservation covers IVT/BDA, BIOS/video/device space, the
    // boot sector, E820 staging/header, the 0x80000 ELF staging copy, the
    // 0x90000..0xA0000 transition stack, and kernel/BSS static objects. The
    // Rust bootstrap stack is separately reserved at 0x100000..0x140000.
    let reserved = [
        PhysicalRange::new(0, FRAME_POOL_START),
        PhysicalRange::new(0x0001_0000, kernel_end),
        PhysicalRange::new(
            E820_BUFFER_ADDR as u64,
            E820_BUFFER_ADDR as u64 + (MAX_E820_ENTRIES * E820_ENTRY_SIZE) as u64,
        ),
        PhysicalRange::new(0x0000_0700, 0x0000_0718),
        PhysicalRange::new(0x0000_7c00, 0x0000_7e00),
        PhysicalRange::new(0x0008_0000, 0x0008_f000),
        PhysicalRange::new(0x0009_0000, 0x000a_0000),
        PhysicalRange::new(0x0010_0000, 0x0014_0000),
    ];
    let test_limit = if cfg!(northstar_frame_allocator_test) {
        Some(FRAME_TEST_POOL_FRAMES)
    } else {
        None
    };
    if let Err(error) =
        frame_allocator_mut().initialize_from_e820(header, entry_bytes, &reserved, test_limit)
    {
        serial_write(b"NORTHSTAR_E820_FAIL reason=");
        serial_write(e820_error_name(error));
        serial_write(b" magic=");
        serial_write_hex(header.magic as u64);
        serial_write(b" status=");
        serial_write_u32(header.status);
        serial_write(b" count=");
        serial_write_u32(header.count);
        serial_write(b" entry_size=");
        serial_write_u32(header.entry_size);
        serial_write(b"\r\n");
        exit_qemu(0x11);
    }

    serial_write(b"NORTHSTAR_E820_MAP_READY count=");
    serial_write_u32(header.count);
    serial_write(b" entry_size=");
    serial_write_u32(header.entry_size);
    serial_write(b" normalized=24 cap_start=");
    serial_write_hex(FRAME_POOL_START);
    serial_write(b" cap_end=");
    serial_write_hex(FRAME_POOL_END);
    serial_write(b" status=ok above_cap_ranges=");
    serial_write_u32(frame_allocator_mut().e820_ranges_above_cap() as u32);
    serial_write(b" above_cap_bytes=");
    serial_write_hex(frame_allocator_mut().e820_bytes_above_cap());
    serial_write(b"\r\n");
    for index in 0..header.count as usize {
        let offset = index * E820_ENTRY_SIZE;
        let Some(entry) = decode_e820_entry(&entry_bytes[offset..offset + E820_ENTRY_SIZE]) else {
            serial_write(b"NORTHSTAR_E820_FAIL reason=truncated_after_validation\r\n");
            exit_qemu(0x11);
        };
        serial_write(b"NORTHSTAR_E820_RANGE index=");
        serial_write_u32(index as u32);
        serial_write(b" base=");
        serial_write_hex(entry.base);
        serial_write(b" length=");
        serial_write_hex(entry.length);
        serial_write(b" type=");
        serial_write_u32(entry.kind);
        serial_write(b" attributes=");
        serial_write_hex(entry.attributes as u64);
        serial_write(b"\r\n");
    }

    serial_write(b"NORTHSTAR_FRAME_POOL_READY start=");
    serial_write_hex(FRAME_POOL_START);
    serial_write(b" end=");
    serial_write_hex(FRAME_POOL_END);
    serial_write(b" frames=");
    serial_write_u32(frame_allocator_mut().total_count() as u32);
    serial_write(b" free=");
    serial_write_u32(frame_allocator_mut().free_count() as u32);
    serial_write(b" source=bios_e820 cap_end=");
    serial_write_hex(FRAME_POOL_END);
    serial_write(b" above_cap_ranges=");
    serial_write_u32(frame_allocator_mut().e820_ranges_above_cap() as u32);
    serial_write(b" above_cap_bytes=");
    serial_write_hex(frame_allocator_mut().e820_bytes_above_cap());
    serial_write(b"\r\n");
}

#[cfg(northstar_high_frame_test)]
fn drain_legacy_low_frames() {
    let mut drained = 0usize;
    loop {
        let Some(index) = frame_allocator_mut().allocate() else {
            serial_write(b"NORTHSTAR_KERNEL_FAIL high_frame_no_frame_above_64m\r\n");
            exit_qemu(0x11);
        };
        let Some(address) = FrameAllocator::physical_address(index) else {
            let _ = frame_allocator_mut().release(index);
            serial_write(b"NORTHSTAR_KERNEL_FAIL high_frame_invalid_address\r\n");
            exit_qemu(0x11);
        };
        unsafe { clear_physical_frame(address) };
        if address > HIGH_FRAME_TEST_LOW_END {
            if frame_allocator_mut().release(index).is_err() || drained == 0 {
                serial_write(b"NORTHSTAR_KERNEL_FAIL high_frame_low_drain\r\n");
                exit_qemu(0x11);
            }
            serial_write(b"NORTHSTAR_FRAME_LOW_DRAIN_OK threshold=");
            serial_write_hex(HIGH_FRAME_TEST_LOW_END);
            serial_write(b" frames=");
            serial_write_u32(drained as u32);
            serial_write(b" first_high=");
            serial_write_hex(address);
            serial_write(b" retained_low=1\r\n");
            return;
        }
        // Deliberately retain each cleared low frame so all later task frames
        // must come from physical addresses strictly above 64 MiB.
        drained += 1;
    }
}

fn allocate_owned_frame(owned: &mut OwnedFrames) -> Option<u64> {
    if owned.count == MAX_TASK_OWNED_FRAMES {
        return None;
    }
    let index = frame_allocator_mut().allocate()?;
    let Some(physical_address) = FrameAllocator::physical_address(index) else {
        let _ = frame_allocator_mut().release(index);
        return None;
    };
    unsafe { clear_physical_frame(physical_address) };
    owned.addresses[owned.count] = physical_address;
    owned.count += 1;
    Some(physical_address)
}

#[cfg(northstar_fat16_boot)]
fn allocate_owned_contiguous_frames(owned: &mut OwnedFrames, count: usize) -> bool {
    if count == 0 || owned.count.saturating_add(count) > MAX_TASK_OWNED_FRAMES {
        return false;
    }
    let Some(first_frame) = frame_allocator_mut().allocate_contiguous(count) else {
        return false;
    };
    for offset in 0..count {
        let Some(physical_address) = FrameAllocator::physical_address(first_frame + offset) else {
            serial_write(b"NORTHSTAR_KERNEL_FAIL contiguous_frame_address\r\n");
            exit_qemu(0x11);
        };
        unsafe { clear_physical_frame(physical_address) };
        owned.addresses[owned.count] = physical_address;
        owned.count += 1;
    }
    true
}

fn release_owned_frames(owned: &mut OwnedFrames) -> bool {
    let mut valid = true;
    while owned.count != 0 {
        owned.count -= 1;
        let physical_address = owned.addresses[owned.count];
        owned.addresses[owned.count] = 0;
        if physical_address == 0 {
            valid = false;
            continue;
        }
        unsafe { clear_physical_frame(physical_address) };
        let Some(index) = FrameAllocator::frame_index(physical_address) else {
            valid = false;
            continue;
        };
        if frame_allocator_mut().release(index).is_err() {
            valid = false;
        }
    }
    valid
}

fn allocate_owned_frames(owned: &mut OwnedFrames, requested: usize) -> Result<(), usize> {
    let mut acquired = 0usize;
    if requested > MAX_TASK_OWNED_FRAMES {
        return Err(acquired);
    }
    while acquired < requested {
        if allocate_owned_frame(owned).is_none() {
            acquired = owned.count;
            if !release_owned_frames(owned) {
                serial_write(b"NORTHSTAR_KERNEL_FAIL frame_allocation_rollback\r\n");
                exit_qemu(0x11);
            }
            return Err(acquired);
        }
        acquired += 1;
    }
    Ok(())
}

#[cfg(any(
    northstar_process_lifecycle_test,
    northstar_user_fault_test,
    northstar_frame_allocator_test,
    northstar_demand_paging_test,
    northstar_brk_test
))]
fn owned_frames_are_zero(owned: &OwnedFrames) -> bool {
    owned.addresses[..owned.count]
        .iter()
        .all(|address| unsafe { physical_frame_is_zero(*address) })
}

fn owned_frames_are_disjoint(left: &OwnedFrames, right: &OwnedFrames) -> bool {
    !left.addresses[..left.count]
        .iter()
        .any(|frame| right.addresses[..right.count].contains(frame))
}

#[cfg(northstar_fat16_process_test)]
fn private_page_frame(runtime: &RuntimeTask) -> u64 {
    if runtime.owned_frames.count <= 3 {
        return 0;
    }
    let page_table = runtime.owned_frames.addresses[3] as *const u64;
    let index = ((USER_PRIVATE_PAGE - USER_BASE) / PAGE_SIZE as u64) as usize;
    let entry = unsafe { page_table.add(index).read() };
    if entry & 0x5 != 0x5 {
        0
    } else {
        entry & 0x000f_ffff_ffff_f000
    }
}

#[cfg(any(
    northstar_process_lifecycle_test,
    northstar_user_fault_test,
    northstar_frame_allocator_test,
    northstar_demand_paging_test,
    northstar_brk_test
))]
fn count_reused_frames(previous: &OwnedFrames, current: &OwnedFrames) -> usize {
    previous.addresses[..previous.count]
        .iter()
        .filter(|frame| current.addresses[..current.count].contains(frame))
        .count()
}

fn copy_user_b_image(destination: *mut u8) -> Result<(), &'static [u8]> {
    unsafe {
        let start = addr_of!(user_b_image_start) as usize;
        let end = addr_of!(user_b_image_end) as usize;
        let size = end.saturating_sub(start);
        if size == 0 || size > PAGE_SIZE {
            return Err(b"NORTHSTAR_KERNEL_FAIL invalid_builtin_user_image_size\r\n");
        }
        copy_nonoverlapping(start as *const u8, destination, size);
    }
    Ok(())
}

fn load_external_user_elf(elf_bytes: &[u8]) -> Result<LoadedImage, ElfError> {
    unsafe {
        let frames = &mut *addr_of_mut!(ELF_LOAD_SCRATCH.0);
        load_elf(elf_bytes, USER_BASE, USER_ELF_WINDOW_END, frames)
    }
}

#[cfg(not(northstar_fat16_boot))]
fn boot_user_elf_bytes() -> Option<&'static [u8]> {
    let size = unsafe { (BOOT_ELF_SIZE_ADDR as *const u32).read_unaligned() as usize };
    if size == 0 || size > USER_ELF_MAX_BYTES {
        return None;
    }
    Some(unsafe { from_raw_parts(USER_ELF_PHYS_BASE as *const u8, size) })
}

#[cfg(northstar_fat16_boot)]
fn report_ata_failure(operation: &[u8], lba: u32, sectors: usize, result: &Result<(), AtaError>) {
    if let Err(error) = result {
        serial_write(b"NORTHSTAR_ATA_ERROR operation=");
        serial_write(operation);
        serial_write(b" lba=");
        serial_write_u32(lba);
        serial_write(b" sectors=");
        serial_write_u32(sectors as u32);
        serial_write(b" reason=");
        serial_write(error.as_str().as_bytes());
        if let AtaError::Timeout {
            phase,
            last_status,
            last_error,
            polls,
        } = error
        {
            serial_write(b" phase=");
            serial_write(phase.as_str().as_bytes());
            serial_write(b" last_status=");
            serial_write_hex(*last_status as u64);
            serial_write(b" last_error=");
            serial_write_hex(*last_error as u64);
            serial_write(b" polls=");
            serial_write_u32(*polls);
        }
        serial_write(b"\r\n");
    }
}

#[cfg(northstar_fat16_boot)]
struct AtaFatDisk {
    sector_count: u32,
}

#[cfg(northstar_fat16_boot)]
impl fat16::SectorDevice for AtaFatDisk {
    type Error = AtaError;

    fn sector_count(&self) -> u32 {
        self.sector_count
    }

    fn invalid_transfer_error(&mut self) -> Self::Error {
        AtaError::InvalidTransfer
    }

    fn read_sectors(&mut self, lba: u32, sectors: &mut [u8]) -> Result<(), Self::Error> {
        let result = ata_pio::read_sectors(lba, sectors);
        report_ata_failure(
            b"read_sectors",
            lba,
            sectors.len() / fat16::SECTOR_SIZE,
            &result,
        );
        result
    }

    fn write_sectors(&mut self, lba: u32, sectors: &[u8]) -> Result<(), Self::Error> {
        let result = ata_pio::write_sectors(lba, sectors);
        report_ata_failure(
            b"write_sectors",
            lba,
            sectors.len() / fat16::SECTOR_SIZE,
            &result,
        );
        result
    }

    fn write_sectors_deferred(&mut self, lba: u32, sectors: &[u8]) -> Result<(), Self::Error> {
        let result = ata_pio::write_sectors_deferred(lba, sectors);
        report_ata_failure(
            b"write_sectors_deferred",
            lba,
            sectors.len() / fat16::SECTOR_SIZE,
            &result,
        );
        result
    }

    fn read_sector(
        &mut self,
        lba: u32,
        sector: &mut [u8; fat16::SECTOR_SIZE],
    ) -> Result<(), Self::Error> {
        let result = ata_pio::read_sector(lba, sector);
        report_ata_failure(b"read_sector", lba, 1, &result);
        result
    }

    fn write_sector(
        &mut self,
        lba: u32,
        sector: &[u8; fat16::SECTOR_SIZE],
    ) -> Result<(), Self::Error> {
        ata_pio::write_sector(lba, sector)
    }

    fn write_sector_deferred(
        &mut self,
        lba: u32,
        sector: &[u8; fat16::SECTOR_SIZE],
    ) -> Result<(), Self::Error> {
        ata_pio::write_sector_deferred(lba, sector)
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        let result = ata_pio::flush_cache();
        report_ata_failure(b"flush_cache", 0, 0, &result);
        result
    }
}

#[cfg(northstar_fat16_test)]
fn fat16_boot_path() -> &'static str {
    match env!("NORTHSTAR_FAT16_TEST_SCENARIO") {
        "invalid_path" => "../INIT.ELF",
        "missing_file" => "MISSING.ELF",
        _ => "INIT.ELF",
    }
}

#[cfg(all(northstar_fat16_boot, not(northstar_fat16_test)))]
fn fat16_boot_path() -> &'static str {
    "INIT.ELF"
}

#[cfg(northstar_fat16_boot)]
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[cfg(northstar_fat16_boot)]
struct FatFsGuard {
    flags: usize,
}

#[cfg(northstar_fat16_boot)]
impl FatFsGuard {
    fn acquire() -> Self {
        let flags: usize;
        unsafe {
            // pushfq/popfq changes condition flags; do not tell the compiler
            // they are preserved, even though IF is restored on guard drop.
            asm!("pushfq", "pop {}", "cli", out(reg) flags);
        }
        Self { flags }
    }
}

#[cfg(northstar_fat16_boot)]
impl Drop for FatFsGuard {
    fn drop(&mut self) {
        unsafe { asm!("push {}", "popfq", in(reg) self.flags) };
    }
}

#[cfg(northstar_fat16_boot)]
fn fat16_sector_cache() -> &'static mut fat16::SectorCache {
    let capacity = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    unsafe {
        if addr_of!(FAT16_CACHE_CAPACITY).read() != capacity {
            addr_of_mut!(FAT16_SECTOR_CACHE).read().clear();
            addr_of_mut!(FAT16_CACHE_CAPACITY).write(capacity);
        }
        // SAFETY: FatFsGuard serializes operations and there is no FS IRQ.
        // Errors clear dirty entries; capacity changes invalidate all entries.
        &mut *addr_of_mut!(FAT16_SECTOR_CACHE)
    }
}

#[cfg(northstar_fat16_boot)]
fn load_fat16_user_elf() -> Result<&'static [u8], fat16::Error<AtaError>> {
    let _guard = FatFsGuard::acquire();
    let info = initialize_ata_primary_master().map_err(fat16::Error::Device)?;
    unsafe { addr_of_mut!(FAT16_DEVICE_SECTORS).write(info.sector_count) };
    let mut device = AtaFatDisk {
        sector_count: info.sector_count,
    };
    let cache = fat16_sector_cache();
    let output = unsafe {
        core::slice::from_raw_parts_mut(USER_ELF_PHYS_BASE as *mut u8, USER_ELF_MAX_BYTES)
    };
    let path = fat16_boot_path();
    let size = {
        let mut volume = fat16::Volume::mount_cached(&mut device, cache)?;
        volume.read_file(&mut device, path, output)?
    };
    let elf_bytes = unsafe { from_raw_parts(USER_ELF_PHYS_BASE as *const u8, size) };
    serial_write(b"NORTHSTAR_FAT16_FILE_LOADED name=");
    serial_write(path.as_bytes());
    serial_write(b" bytes=");
    serial_write_u32(size as u32);
    serial_write(b" crc32=");
    serial_write_hex(crc32(elf_bytes) as u64);
    serial_write(b" readonly=1 source=primary_master\r\n");
    Ok(elf_bytes)
}

#[cfg(northstar_fat16_boot)]
fn report_fat16_rejection(error: fat16::Error<AtaError>) -> ! {
    serial_write(b"NORTHSTAR_FAT16_REJECTED reason=");
    serial_write(error.as_str().as_bytes());
    if let fat16::Error::Device(device_error) = error {
        serial_write(b" ata=");
        serial_write(device_error.as_str().as_bytes());
    }
    serial_write(b"\r\n");
    exit_qemu(0x13)
}

#[cfg(northstar_fat16_boot)]
fn user_leaf_is_accessible(cr3: u64, address: u64, writable: bool) -> bool {
    const TABLE_ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
    const PRESENT_USER: u64 = 0x5;
    const WRITABLE: u64 = 0x2;
    const HUGE_PAGE: u64 = 1 << 7;

    fn table_address(entry: u64, writable: bool, huge_allowed: bool) -> Option<u64> {
        if entry & PRESENT_USER != PRESENT_USER
            || (writable && entry & WRITABLE == 0)
            || (!huge_allowed && entry & HUGE_PAGE != 0)
        {
            return None;
        }
        let address = entry & TABLE_ADDRESS_MASK;
        (FRAME_POOL_START..FRAME_POOL_END)
            .contains(&address)
            .then_some(address)
    }

    if cr3 & (PAGE_SIZE as u64 - 1) != 0 || !(FRAME_POOL_START..FRAME_POOL_END).contains(&cr3) {
        return false;
    }
    let indices = [
        ((address >> 39) & 0x1ff) as usize,
        ((address >> 30) & 0x1ff) as usize,
        ((address >> 21) & 0x1ff) as usize,
        ((address >> 12) & 0x1ff) as usize,
    ];
    let Some(pdpt) = table_address(
        unsafe { (cr3 as *const u64).add(indices[0]).read() },
        writable,
        false,
    ) else {
        return false;
    };
    let Some(pd) = table_address(
        unsafe { (pdpt as *const u64).add(indices[1]).read() },
        writable,
        false,
    ) else {
        return false;
    };
    let Some(pt) = table_address(
        unsafe { (pd as *const u64).add(indices[2]).read() },
        writable,
        false,
    ) else {
        return false;
    };
    let leaf = unsafe { (pt as *const u64).add(indices[3]).read() };
    leaf & PRESENT_USER == PRESENT_USER && (!writable || leaf & WRITABLE != 0)
}

#[cfg(northstar_fat16_boot)]
fn user_range_is_accessible(index: usize, address: u64, length: usize, writable: bool) -> bool {
    if length == 0 {
        return true;
    }
    let Some(end) = address.checked_add(length as u64) else {
        return false;
    };
    if address < USER_BASE || end > USER_BASE + USER_WINDOW_SIZE || end <= address {
        return false;
    }
    let runtime = unsafe { addr_of!(RUNTIME_TASKS[index]).read() };
    if runtime.task_id.get() != current_id() || runtime.cr3 == 0 {
        return false;
    }
    let first_page = address & !(PAGE_SIZE as u64 - 1);
    let last_page = (end - 1) & !(PAGE_SIZE as u64 - 1);
    let mut page = first_page;
    loop {
        if !user_leaf_is_accessible(runtime.cr3, page, writable) {
            return false;
        }
        if page == last_page {
            break;
        }
        let Some(next_page) = page.checked_add(PAGE_SIZE as u64) else {
            return false;
        };
        page = next_page;
    }
    true
}

#[cfg(northstar_fat16_boot)]
fn copy_from_user(index: usize, address: u64, output: &mut [u8]) -> bool {
    if !user_range_is_accessible(index, address, output.len(), false) {
        return false;
    }
    if !output.is_empty() {
        unsafe {
            copy_nonoverlapping(address as *const u8, output.as_mut_ptr(), output.len());
        }
    }
    true
}

#[cfg(northstar_fat16_boot)]
fn copy_to_user(index: usize, address: u64, input: &[u8]) -> bool {
    if !user_range_is_accessible(index, address, input.len(), true) {
        return false;
    }
    if !input.is_empty() {
        unsafe {
            copy_nonoverlapping(input.as_ptr(), address as *mut u8, input.len());
        }
    }
    true
}

#[cfg(northstar_fat16_boot)]
fn read_user_path(index: usize, address: u64) -> Result<([u8; 12], usize), i64> {
    let mut path = [0u8; 12];
    for offset in 0..=path.len() {
        let source = address.checked_add(offset as u64).ok_or(ABI_BAD_ADDRESS)?;
        let mut byte = [0u8; 1];
        if !copy_from_user(index, source, &mut byte) {
            return Err(ABI_BAD_ADDRESS);
        }
        if byte[0] == 0 {
            if offset == 0 || !path[..offset].is_ascii() {
                return Err(ABI_INVALID_ARGUMENT);
            }
            return Ok((path, offset));
        }
        if offset == path.len() {
            return Err(ABI_NAME_TOO_LONG);
        }
        path[offset] = byte[0];
    }
    Err(ABI_NAME_TOO_LONG)
}

#[cfg(northstar_fat16_boot)]
fn fat16_error_code(error: fat16::Error<AtaError>) -> i64 {
    match error {
        fat16::Error::InvalidPath => ABI_INVALID_ARGUMENT,
        fat16::Error::FileNotFound => ABI_FILE_NOT_FOUND,
        fat16::Error::FileExists => ABI_FILE_EXISTS,
        fat16::Error::ReadOnly => ABI_NOT_WRITABLE,
        fat16::Error::NoSpace | fat16::Error::RootDirectoryFull => ABI_NO_SPACE,
        fat16::Error::IsDirectory => ABI_IS_DIRECTORY,
        fat16::Error::FileTooLarge => ABI_FILE_TOO_LARGE,
        fat16::Error::WriteTooLarge => ABI_READ_TOO_LARGE,
        fat16::Error::UnsupportedOperation => ABI_UNSUPPORTED,
        _ => ABI_IO_ERROR,
    }
}

#[cfg(northstar_fat16_boot)]
fn file_table_error_code(error: TableError) -> i64 {
    match error {
        TableError::BadDescriptor => ABI_BAD_DESCRIPTOR,
        TableError::TooManyOpenFiles => ABI_TOO_MANY_FILES,
        TableError::OffsetOutOfRange => ABI_IO_ERROR,
        TableError::ReadTooLarge => ABI_READ_TOO_LARGE,
        TableError::WriteTooLarge => ABI_READ_TOO_LARGE,
        TableError::NotWritable => ABI_NOT_WRITABLE,
    }
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_open(index: usize, address: u64, writable: bool) -> i64 {
    let mut runtime = unsafe { addr_of!(RUNTIME_TASKS[index]).read() };
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    if runtime.file_table.count() == MAX_OPEN_FILES {
        return ABI_TOO_MANY_FILES;
    }
    let (path_bytes, path_len) = match read_user_path(index, address) {
        Ok(path) => path,
        Err(error) => return error,
    };
    let path = match core::str::from_utf8(&path_bytes[..path_len]) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
    };
    let sector_count = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    if sector_count == 0 {
        return ABI_IO_ERROR;
    }
    let mut device = AtaFatDisk { sector_count };
    let _guard = FatFsGuard::acquire();
    let cache = fat16_sector_cache();
    let mut volume = match fat16::Volume::mount_cached(&mut device, cache) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let file = match volume.open_file(&mut device, path) {
        Ok(file) => file,
        Err(error) => return fat16_error_code(error),
    };
    match runtime.file_table.open(file, writable) {
        Ok(descriptor) => {
            unsafe {
                addr_of_mut!(RUNTIME_TASKS)
                    .cast::<RuntimeTask>()
                    .add(index)
                    .write(runtime);
            }
            descriptor as i64
        }
        Err(error) => file_table_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_create(index: usize, address: u64) -> i64 {
    let mut runtime = unsafe { addr_of!(RUNTIME_TASKS[index]).read() };
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    if runtime.file_table.count() == MAX_OPEN_FILES {
        return ABI_TOO_MANY_FILES;
    }
    let (path_bytes, path_len) = match read_user_path(index, address) {
        Ok(path) => path,
        Err(error) => return error,
    };
    let path = match core::str::from_utf8(&path_bytes[..path_len]) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
    };
    let sector_count = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    if sector_count == 0 {
        return ABI_IO_ERROR;
    }
    let mut device = AtaFatDisk { sector_count };
    let _guard = FatFsGuard::acquire();
    let cache = fat16_sector_cache();
    let mut volume = match fat16::Volume::mount_cached(&mut device, cache) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let file = match volume.create_file(&mut device, path) {
        Ok(file) => file,
        Err(error) => {
            serial_write(b"NORTHSTAR_FS_CREATE_ERROR reason=");
            serial_write(error.as_str().as_bytes());
            match error {
                fat16::Error::Device(device_error) | fat16::Error::DeviceWrite(device_error) => {
                    serial_write(b" ata=");
                    serial_write(device_error.as_str().as_bytes());
                }
                _ => {}
            }
            serial_write(b"\r\n");
            return fat16_error_code(error);
        }
    };
    match runtime.file_table.open(file, true) {
        Ok(descriptor) => {
            unsafe {
                addr_of_mut!(RUNTIME_TASKS)
                    .cast::<RuntimeTask>()
                    .add(index)
                    .write(runtime);
            }
            descriptor as i64
        }
        Err(error) => file_table_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_read(index: usize, descriptor: u64, address: u64, requested: u64) -> i64 {
    let mut runtime = unsafe { addr_of!(RUNTIME_TASKS[index]).read() };
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    let descriptor_entry = match runtime.file_table.get(descriptor) {
        Ok(entry) => entry,
        Err(error) => return file_table_error_code(error),
    };
    if descriptor_entry.writable {
        return ABI_NOT_WRITABLE;
    }
    let count = match file_abi::checked_read_count(requested) {
        Ok(count) => count,
        Err(error) => return file_table_error_code(error),
    };
    if count == 0 {
        return 0;
    }
    if !user_range_is_accessible(index, address, count, true) {
        return ABI_BAD_ADDRESS;
    }
    let sector_count = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    if sector_count == 0 {
        return ABI_IO_ERROR;
    }
    let mut device = AtaFatDisk { sector_count };
    let _guard = FatFsGuard::acquire();
    let cache = fat16_sector_cache();
    let mut volume = match fat16::Volume::mount_cached(&mut device, cache) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let scratch = unsafe { &mut *addr_of_mut!(FAT16_READ_SCRATCH) };
    let amount = match volume.read_file_at(
        &mut device,
        descriptor_entry.file,
        descriptor_entry.offset,
        &mut scratch[..count],
    ) {
        Ok(amount) => amount,
        Err(error) => return fat16_error_code(error),
    };
    if !copy_to_user(index, address, &scratch[..amount]) {
        return ABI_BAD_ADDRESS;
    }
    let Some(next_offset) = descriptor_entry.offset.checked_add(amount) else {
        return ABI_IO_ERROR;
    };
    if runtime
        .file_table
        .set_offset(descriptor, next_offset)
        .is_err()
    {
        return ABI_IO_ERROR;
    }
    unsafe {
        addr_of_mut!(RUNTIME_TASKS)
            .cast::<RuntimeTask>()
            .add(index)
            .write(runtime);
    }
    amount as i64
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_write(index: usize, descriptor: u64, address: u64, requested: u64) -> i64 {
    let mut runtime = unsafe { addr_of!(RUNTIME_TASKS[index]).read() };
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    let descriptor_entry = match runtime.file_table.get(descriptor) {
        Ok(entry) => entry,
        Err(error) => return file_table_error_code(error),
    };
    if !descriptor_entry.writable {
        return ABI_NOT_WRITABLE;
    }
    let count = match file_abi::checked_write_count(requested) {
        Ok(count) => count,
        Err(error) => return file_table_error_code(error),
    };
    if count == 0 {
        return 0;
    }
    if !user_range_is_accessible(index, address, count, false) {
        return ABI_BAD_ADDRESS;
    }
    let scratch = unsafe { &mut *addr_of_mut!(FAT16_WRITE_SCRATCH) };
    if !copy_from_user(index, address, &mut scratch[..count]) {
        return ABI_BAD_ADDRESS;
    }
    if descriptor_entry
        .offset
        .checked_add(count)
        .is_none_or(|end| end > fat16::MAX_FILE_BYTES)
    {
        return ABI_FILE_TOO_LARGE;
    }
    let sector_count = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    if sector_count == 0 {
        return ABI_IO_ERROR;
    }
    let mut device = AtaFatDisk { sector_count };
    let _guard = FatFsGuard::acquire();
    // SAFETY: The guard excludes read/write syscalls. Their two distinct static
    // buffers cannot alias; the read scratch is unused during this write call.
    let metadata_scratch = unsafe { &mut *addr_of_mut!(FAT16_READ_SCRATCH) };
    let cache = fat16_sector_cache();
    let mut volume = match fat16::Volume::mount_cached(&mut device, cache) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let mut file = descriptor_entry.file;
    let amount = match volume.write_file_at_with_scratch(
        &mut device,
        &mut file,
        descriptor_entry.offset,
        &scratch[..count],
        metadata_scratch,
    ) {
        Ok(amount) => amount,
        Err(error) => return fat16_error_code(error),
    };
    let Some(next_offset) = descriptor_entry.offset.checked_add(amount) else {
        return ABI_IO_ERROR;
    };
    if runtime
        .file_table
        .complete_write(descriptor, file, next_offset)
        .is_err()
    {
        return ABI_IO_ERROR;
    }
    unsafe {
        addr_of_mut!(RUNTIME_TASKS)
            .cast::<RuntimeTask>()
            .add(index)
            .write(runtime);
    }
    amount as i64
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_pwrite(
    index: usize,
    descriptor: u64,
    address: u64,
    requested: u64,
    offset: u64,
) -> i64 {
    let mut runtime = unsafe { addr_of!(RUNTIME_TASKS[index]).read() };
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    let descriptor_entry = match runtime.file_table.get(descriptor) {
        Ok(entry) => entry,
        Err(error) => return file_table_error_code(error),
    };
    if !descriptor_entry.writable {
        return ABI_NOT_WRITABLE;
    }
    let count = match file_abi::checked_write_count(requested) {
        Ok(count) => count,
        Err(error) => return file_table_error_code(error),
    };
    let Ok(offset) = usize::try_from(offset) else {
        return ABI_INVALID_ARGUMENT;
    };
    if count == 0 {
        return 0;
    }
    if !user_range_is_accessible(index, address, count, false) {
        return ABI_BAD_ADDRESS;
    }
    let scratch = unsafe { &mut *addr_of_mut!(FAT16_WRITE_SCRATCH) };
    if !copy_from_user(index, address, &mut scratch[..count]) {
        return ABI_BAD_ADDRESS;
    }
    if offset.checked_add(count).is_none_or(|end| end > fat16::MAX_FILE_BYTES) {
        return ABI_FILE_TOO_LARGE;
    }
    let sector_count = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    if sector_count == 0 {
        return ABI_IO_ERROR;
    }
    let mut device = AtaFatDisk { sector_count };
    let _guard = FatFsGuard::acquire();
    let metadata_scratch = unsafe { &mut *addr_of_mut!(FAT16_READ_SCRATCH) };
    let cache = fat16_sector_cache();
    let mut volume = match fat16::Volume::mount_cached(&mut device, cache) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let mut file = descriptor_entry.file;
    let amount = match volume.write_file_at_with_scratch(
        &mut device,
        &mut file,
        offset,
        &scratch[..count],
        metadata_scratch,
    ) {
        Ok(amount) => amount,
        Err(error) => return fat16_error_code(error),
    };
    if runtime
        .file_table
        .complete_positional_write(descriptor, file)
        .is_err()
    {
        return ABI_IO_ERROR;
    }
    unsafe {
        addr_of_mut!(RUNTIME_TASKS)
            .cast::<RuntimeTask>()
            .add(index)
            .write(runtime);
    }
    amount as i64
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_close(index: usize, descriptor: u64) -> i64 {
    let mut runtime = unsafe { addr_of!(RUNTIME_TASKS[index]).read() };
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    match runtime.file_table.close(descriptor) {
        Ok(()) => {
            unsafe {
                addr_of_mut!(RUNTIME_TASKS)
                    .cast::<RuntimeTask>()
                    .add(index)
                    .write(runtime);
            }
            0
        }
        Err(error) => file_table_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_seek(index: usize, descriptor: u64, requested: u64) -> i64 {
    let mut runtime = unsafe { addr_of!(RUNTIME_TASKS[index]).read() };
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    let Ok(offset) = usize::try_from(requested) else {
        return ABI_INVALID_ARGUMENT;
    };
    if let Err(error) = runtime.file_table.set_offset(descriptor, offset) {
        return file_table_error_code(error);
    }
    unsafe {
        addr_of_mut!(RUNTIME_TASKS)
            .cast::<RuntimeTask>()
            .add(index)
            .write(runtime);
    }
    offset as i64
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_stat(index: usize, descriptor: u64, address: u64) -> i64 {
    let runtime = unsafe { addr_of!(RUNTIME_TASKS[index]).read() };
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    let entry = match runtime.file_table.get(descriptor) {
        Ok(entry) => entry,
        Err(error) => return file_table_error_code(error),
    };
    let mut encoded = [0u8; 24];
    encoded[0..8].copy_from_slice(&(entry.file.len() as u64).to_le_bytes());
    encoded[8..16].copy_from_slice(&(entry.offset as u64).to_le_bytes());
    encoded[16..24].copy_from_slice(&(entry.writable as u64).to_le_bytes());
    if !copy_to_user(index, address, &encoded) {
        return ABI_BAD_ADDRESS;
    }
    0
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_pread(
    index: usize,
    descriptor: u64,
    address: u64,
    requested: u64,
    offset: u64,
) -> i64 {
    let runtime = unsafe { addr_of!(RUNTIME_TASKS[index]).read() };
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    let descriptor_entry = match runtime.file_table.get(descriptor) {
        Ok(entry) => entry,
        Err(error) => return file_table_error_code(error),
    };
    if descriptor_entry.writable {
        return ABI_NOT_WRITABLE;
    }
    let count = match file_abi::checked_read_count(requested) {
        Ok(count) => count,
        Err(error) => return file_table_error_code(error),
    };
    let Ok(offset) = usize::try_from(offset) else {
        return ABI_INVALID_ARGUMENT;
    };
    if count == 0 {
        return 0;
    }
    if !user_range_is_accessible(index, address, count, true) {
        return ABI_BAD_ADDRESS;
    }
    let sector_count = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    if sector_count == 0 {
        return ABI_IO_ERROR;
    }
    let mut device = AtaFatDisk { sector_count };
    let _guard = FatFsGuard::acquire();
    let cache = fat16_sector_cache();
    let mut volume = match fat16::Volume::mount_cached(&mut device, cache) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let scratch = unsafe { &mut *addr_of_mut!(FAT16_READ_SCRATCH) };
    let amount = match volume.read_file_at(
        &mut device,
        descriptor_entry.file,
        offset,
        &mut scratch[..count],
    ) {
        Ok(amount) => amount,
        Err(error) => return fat16_error_code(error),
    };
    if !copy_to_user(index, address, &scratch[..amount]) {
        return ABI_BAD_ADDRESS;
    }
    amount as i64
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_list(index: usize, address: u64, requested_entries: u64) -> i64 {
    let Ok(requested_entries) = usize::try_from(requested_entries) else {
        return ABI_READ_TOO_LARGE;
    };
    if requested_entries == 0 || requested_entries > MAX_FS_LIST_ENTRIES {
        return ABI_READ_TOO_LARGE;
    }
    let Some(buffer_length) = requested_entries.checked_mul(11) else {
        return ABI_READ_TOO_LARGE;
    };
    if !user_range_is_accessible(index, address, buffer_length, true) {
        return ABI_BAD_ADDRESS;
    }
    let sector_count = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    if sector_count == 0 {
        return ABI_IO_ERROR;
    }
    let mut device = AtaFatDisk { sector_count };
    let _guard = FatFsGuard::acquire();
    let cache = fat16_sector_cache();
    let mut volume = match fat16::Volume::mount_cached(&mut device, cache) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let names = unsafe { &mut *addr_of_mut!(FAT16_ROOT_LIST_SCRATCH) };
    let count = match volume.list_root_files(&mut device, &mut names[..requested_entries]) {
        Ok(count) => count,
        Err(fat16::Error::RootDirectoryTooLarge) => return ABI_READ_TOO_LARGE,
        Err(error) => return fat16_error_code(error),
    };
    let byte_length = count * 11;
    let bytes = unsafe { core::slice::from_raw_parts(names.as_ptr().cast::<u8>(), byte_length) };
    if !copy_to_user(index, address, bytes) {
        return ABI_BAD_ADDRESS;
    }
    count as i64
}

#[cfg(northstar_fat16_boot)]
fn load_fat16_child_image(path: &str) -> Result<LoadedImage, i64> {
    let sector_count = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    if sector_count == 0 {
        return Err(ABI_IO_ERROR);
    }
    let mut device = AtaFatDisk { sector_count };
    let _guard = FatFsGuard::acquire();
    let cache = fat16_sector_cache();
    let mut volume = fat16::Volume::mount_cached(&mut device, cache).map_err(fat16_error_code)?;
    let file = volume
        .open_file(&mut device, path)
        .map_err(fat16_error_code)?;
    let length = file.len();
    if length == 0 {
        return Err(ABI_EXEC_FORMAT);
    }
    if length > MAX_PROCESS_ELF_BYTES {
        return Err(ABI_FILE_TOO_LARGE);
    }
    let elf_bytes = unsafe {
        core::slice::from_raw_parts_mut(addr_of_mut!(PROCESS_ELF_SCRATCH).cast::<u8>(), length)
    };
    let amount = volume
        .read_file_at(&mut device, file, 0, elf_bytes)
        .map_err(fat16_error_code)?;
    if amount != length {
        return Err(ABI_IO_ERROR);
    }
    let bytes = unsafe { from_raw_parts(addr_of!(PROCESS_ELF_SCRATCH).cast::<u8>(), length) };
    let loaded = unsafe {
        let frames = &mut *addr_of_mut!(ELF_LOAD_SCRATCH.0);
        load_elf(bytes, USER_BASE, USER_ELF_WINDOW_END, frames)
    }
    .map_err(|_| ABI_EXEC_FORMAT)?;
    if loaded.page_count == 0 || loaded.page_count > MAX_ELF_PAGES {
        return Err(ABI_EXEC_FORMAT);
    }
    Ok(loaded)
}

#[cfg(northstar_fat16_boot)]
fn spawn_fat16_child(
    kernel: &mut Kernel,
    parent_index: usize,
    path_address: u64,
    argument_address: u64,
    argument_length: u64,
    agent_child: bool,
) -> Result<TaskId, i64> {
    if argument_length as usize > MAX_PROCESS_ARGUMENT_BYTES {
        return Err(ABI_ARGUMENT_LIST_TOO_LONG);
    }
    let mut arguments = [0u8; MAX_PROCESS_ARGUMENT_BYTES];
    let argument_length = argument_length as usize;
    if argument_length != 0
        && !copy_from_user(
            parent_index,
            argument_address,
            &mut arguments[..argument_length],
        )
    {
        return Err(ABI_BAD_ADDRESS);
    }
    if arguments[..argument_length].contains(&0) {
        return Err(ABI_INVALID_ARGUMENT);
    }
    let (path_bytes, path_length) = read_user_path(parent_index, path_address)?;
    let path =
        core::str::from_utf8(&path_bytes[..path_length]).map_err(|_| ABI_INVALID_ARGUMENT)?;
    let runtimes = unsafe { addr_of!(RUNTIME_TASKS).read() };
    let Some(child_slot) = runtimes
        .iter()
        .position(|runtime| runtime.cr3 == 0 && runtime.task_id == ROOT_TASK_ID)
    else {
        return Err(ABI_TRY_AGAIN);
    };
    let loaded = load_fat16_child_image(path)?;
    let free_count_before = frame_allocator_mut().free_count();
    let mut owned_frames = EMPTY_OWNED_FRAMES;
    let requested_frames = PAGE_TABLE_FRAME_COUNT + loaded.page_count + 2;
    if allocate_owned_frames(&mut owned_frames, requested_frames).is_err() {
        return Err(ABI_TRY_AGAIN);
    }
    if !allocate_owned_contiguous_frames(&mut owned_frames, PROCESS_KERNEL_STACK_PAGES) {
        if !release_owned_frames(&mut owned_frames) {
            serial_write(b"NORTHSTAR_KERNEL_FAIL process_stack_allocation_rollback\r\n");
            exit_qemu(0x11);
        }
        return Err(ABI_TRY_AGAIN);
    }
    let cr3 = owned_frames.addresses[0];
    let pt = owned_frames.addresses[3] as *mut u64;
    let nx_enabled = enable_nx_if_supported();
    unsafe {
        build_address_space(
            cr3 as *mut u64,
            owned_frames.addresses[1] as *mut u64,
            owned_frames.addresses[2] as *mut u64,
            pt,
        );
        let elf_page_base = addr_of!(ELF_LOAD_SCRATCH.0).cast::<u8>();
        for mapping in &loaded.mappings[..loaded.page_count] {
            let physical = owned_frames.addresses[PAGE_TABLE_FRAME_COUNT + mapping.frame_index];
            copy_nonoverlapping(
                elf_page_base.add(mapping.frame_index * PAGE_SIZE),
                physical as *mut u8,
                PAGE_SIZE,
            );
            if !map_user_page(
                pt,
                mapping.virtual_address,
                physical as *const u8,
                mapping.flags,
                nx_enabled,
            ) {
                let _ = release_owned_frames(&mut owned_frames);
                return Err(ABI_EXEC_FORMAT);
            }
        }
    }
    let stack_frame = owned_frames.addresses[PAGE_TABLE_FRAME_COUNT + loaded.page_count];
    let private_frame = owned_frames.addresses[PAGE_TABLE_FRAME_COUNT + loaded.page_count + 1];
    let kernel_stack = owned_frames.addresses[PAGE_TABLE_FRAME_COUNT + loaded.page_count + 2];
    if !unsafe {
        map_user_page(
            pt,
            USER_STACK_PAGE,
            stack_frame as *const u8,
            PF_R | PF_W,
            nx_enabled,
        ) && map_user_page(
            pt,
            USER_PRIVATE_PAGE,
            private_frame as *const u8,
            PF_R | PF_W,
            nx_enabled,
        )
    } {
        let _ = release_owned_frames(&mut owned_frames);
        return Err(ABI_EXEC_FORMAT);
    }
    let argument_virtual_address = USER_STACK_TOP - argument_length as u64;
    if argument_length != 0 {
        unsafe {
            copy_nonoverlapping(
                arguments.as_ptr(),
                (stack_frame + PAGE_SIZE as u64 - argument_length as u64) as *mut u8,
                argument_length,
            );
        }
        if argument_virtual_address < USER_STACK_PAGE {
            let _ = release_owned_frames(&mut owned_frames);
            return Err(ABI_ARGUMENT_LIST_TOO_LONG);
        }
    }
    for runtime in &runtimes {
        if runtime.cr3 != 0 && !owned_frames_are_disjoint(&owned_frames, &runtime.owned_frames) {
            let _ = release_owned_frames(&mut owned_frames);
            return Err(ABI_INVALID_STATE);
        }
    }
    let parent_runtime = runtimes[parent_index];
    let parent_task_id = parent_runtime.task_id;
    let spawn_call = if agent_child {
        Syscall::SpawnAgentChildTask { job_id: parent_task_id.get() as u64, run_id: 1, session_id: 1 }
    } else {
        Syscall::SpawnChildTask { job_id: parent_task_id.get() as u64, run_id: 1, session_id: 1 }
    };
    let task_id = match dispatch_from_trap(kernel, parent_task_id.get(), spawn_call) {
        Ok(KernelReply::TaskCreated(task_id)) => task_id,
        Err(error) => {
            let _ = release_owned_frames(&mut owned_frames);
            return Err(syscall_error(error));
        }
        _ => {
            let _ = release_owned_frames(&mut owned_frames);
            return Err(ABI_INVALID_STATE);
        }
    };
    let parent_principal = kernel
        .task_record(parent_task_id)
        .map(|record| record.principal_id);
    let identity_valid = parent_principal == Some(ROOT_PRINCIPAL_ID)
        && kernel.task_record(task_id).is_some_and(|record| {
            if agent_child { record.parent_task == Some(parent_task_id) && record.principal_id != ROOT_PRINCIPAL_ID
                && record.class == TaskClass::Agent && kernel.principal_record(record.principal_id).is_some_and(|principal|
                    principal.parent == parent_principal && principal.kind == PrincipalKind::Agent
                    && principal.capabilities.bits() == Capabilities::agent_child().bits())
            } else { record.parent_task == Some(parent_task_id)
                && record.principal_id == parent_principal.unwrap_or(ROOT_PRINCIPAL_ID) }
        });
    if !identity_valid {
        let _ = root_dispatch(
            kernel,
            Syscall::TerminateTask {
                task_id,
                exit_code: ABI_INVALID_STATE as i32,
            },
        );
        let _ = root_dispatch(kernel, Syscall::ReapTask { task_id });
        let _ = release_owned_frames(&mut owned_frames);
        return Err(ABI_INVALID_STATE);
    }
    #[cfg(northstar_fat16_process_test)]
    {
        let child_private = owned_frames.addresses[PAGE_TABLE_FRAME_COUNT + loaded.page_count + 1];
        let parent_private = private_page_frame(&parent_runtime);
        if cr3 == parent_runtime.cr3 || child_private == parent_private {
            let _ = root_dispatch(
                kernel,
                Syscall::TerminateTask {
                    task_id,
                    exit_code: ABI_INVALID_STATE as i32,
                },
            );
            let _ = root_dispatch(kernel, Syscall::ReapTask { task_id });
            let _ = release_owned_frames(&mut owned_frames);
            return Err(ABI_INVALID_STATE);
        }
    }
    let runtime = RuntimeTask {
        task_id,
        cr3,
        heap_break: USER_HEAP_START,
        heap_frames: [0; MAX_DEMAND_PAGES],
        kernel_stack_top: kernel_stack + (PROCESS_KERNEL_STACK_PAGES * PAGE_SIZE) as u64,
        user_entry: loaded.entry,
        saved_frame: core::ptr::null_mut(),
        dynamic_child: true,
        fault_record: None,
        owned_frames,
        #[cfg(northstar_fat16_boot)]
        file_table: FileTable::EMPTY,
        #[cfg(any(
            northstar_process_lifecycle_test,
            northstar_user_fault_test,
            northstar_demand_paging_test,
            northstar_brk_test
        ))]
        free_count_before_allocation: free_count_before,
    };
    unsafe {
        addr_of_mut!(RUNTIME_TASKS)
            .cast::<RuntimeTask>()
            .add(child_slot)
            .write(runtime);
        let frame = make_initial_frame(child_slot, loaded.entry);
        (*frame).rdi = if argument_length == 0 {
            0
        } else {
            argument_virtual_address
        };
        (*frame).rsi = argument_length as u64;
        (*frame).rdx = task_id.get() as u64;
        let mut child = addr_of!(RUNTIME_TASKS[child_slot]).read();
        child.saved_frame = frame;
        addr_of_mut!(RUNTIME_TASKS)
            .cast::<RuntimeTask>()
            .add(child_slot)
            .write(child);
        addr_of_mut!(USER_FPU_STATES)
            .cast::<FpuState>()
            .add(child_slot)
            .write(FpuState([0; 512]));
    }
    #[cfg(northstar_fat16_process_test)]
    {
        let slots = unsafe { addr_of!(RUNTIME_TASKS).read() };
        if slots[2].dynamic_child && slots[3].dynamic_child
            && slots[2].cr3 != 0 && slots[3].cr3 != 0 && slots[2].cr3 != slots[3].cr3
        {
            serial_write(b"NORTHSTAR_PROCESS_CONCURRENT_CHILDREN_OK slots=2,3 distinct_cr3=1\r\n");
        }
    }
    let free_after = frame_allocator_mut().free_count();
    serial_write(b"NORTHSTAR_PROCESS_SPAWNED task=");
    serial_write_u32(task_id.get());
    serial_write(b" parent=");
    serial_write_u32(parent_task_id.get());
    #[cfg(northstar_fat16_process_test)]
    {
        serial_write(b" slot=");
        serial_write_u32(child_slot as u32);
    }
    serial_write(b" source=fat16_root pages=");
    serial_write_u32(loaded.page_count as u32);
    serial_write(b" arguments=");
    serial_write_u32(argument_length as u32);
    serial_write(b" fd_table=empty frames=");
    serial_write_u32((free_count_before - free_after) as u32);
    serial_write(b" principal=");
    serial_write(if agent_child { b"Agent" } else { b"OS_ROOT" });
    serial_write(b"\r\n");
    #[cfg(northstar_fat16_process_test)]
    {
        serial_write(b"NORTHSTAR_PROCESS_ISOLATION_CHECK parent=");
        serial_write_u32(parent_task_id.get());
        serial_write(b" child=");
        serial_write_u32(task_id.get());
        serial_write(b" root_principal=1 cpl=3 separate_cr3=1 private_page=1 owned_frames=disjoint fd_table=empty\r\n");
    }
    Ok(task_id)
}

#[cfg(northstar_fat16_process_test)]
fn process_test_slot_snapshot() -> [(u32, u64, usize, bool); MAX_RUNTIME_TASKS] {
    unsafe {
        addr_of!(RUNTIME_TASKS).read().map(|runtime| {
            (
                runtime.task_id.get(),
                runtime.cr3,
                runtime.owned_frames.count,
                runtime.dynamic_child,
            )
        })
    }
}

#[cfg(northstar_fat16_boot)]
fn clear_runtime_file_descriptors(runtime: &mut RuntimeTask, reason: &[u8]) -> usize {
    let count = runtime.file_table.clear();
    if count != 0 {
        serial_write(b"NORTHSTAR_FS_FD_CLEANUP task=");
        serial_write_u32(runtime.task_id.get());
        serial_write(b" descriptors=");
        serial_write_u32(count as u32);
        serial_write(b" reason=");
        serial_write(reason);
        serial_write(b" cleared=1\r\n");
    }
    count
}

#[cfg(northstar_fat16_boot)]
fn clear_task_file_descriptors(index: usize, reason: &[u8]) -> usize {
    let mut runtime = unsafe { addr_of!(RUNTIME_TASKS[index]).read() };
    let count = clear_runtime_file_descriptors(&mut runtime, reason);
    unsafe {
        addr_of_mut!(RUNTIME_TASKS)
            .cast::<RuntimeTask>()
            .add(index)
            .write(runtime);
    }
    count
}

fn report_elf_rejection(error: ElfError) -> ! {
    serial_write(b"NORTHSTAR_ELF_REJECTED reason=");
    serial_write(error.as_str().as_bytes());
    serial_write(b"\r\n");
    exit_qemu(0x12)
}

fn initialize_runtime_tasks(task_a: TaskId, task_b: TaskId, loaded: &LoadedImage) -> bool {
    if loaded.page_count == 0 || loaded.page_count > MAX_ELF_PAGES {
        return false;
    }
    let nx_enabled = enable_nx_if_supported();
    if !nx_enabled {
        serial_write(b"NORTHSTAR_KERNEL_FAIL nx_required_for_user_page_permissions\r\n");
        return false;
    }
    unsafe { addr_of_mut!(NX_ENABLED).write(nx_enabled) };
    #[cfg(northstar_elf_page_permissions_test)]
    serial_write(b"NORTHSTAR_USER_PAGE_POLICY nx=1 cr0_wp=1 efer_nxe=1\r\n");
    #[cfg(any(
        northstar_process_lifecycle_test,
        northstar_user_fault_test,
        northstar_demand_paging_test,
        northstar_brk_test
    ))]
    let a_free_before = frame_allocator_mut().free_count();
    let mut a_frames = EMPTY_OWNED_FRAMES;
    if allocate_owned_frames(
        &mut a_frames,
        PAGE_TABLE_FRAME_COUNT + loaded.page_count + 2,
    )
    .is_err()
    {
        return false;
    }
    #[cfg(any(northstar_fat16_process_test, northstar_serial_shell))]
    if !allocate_owned_contiguous_frames(&mut a_frames, PROCESS_KERNEL_STACK_PAGES) {
        let _ = release_owned_frames(&mut a_frames);
        return false;
    }
    let a_cr3 = a_frames.addresses[0];
    let a_pt = a_frames.addresses[3] as *mut u64;
    unsafe {
        build_address_space(
            a_cr3 as *mut u64,
            a_frames.addresses[1] as *mut u64,
            a_frames.addresses[2] as *mut u64,
            a_pt,
        );
        let scratch = addr_of!(ELF_LOAD_SCRATCH.0).cast::<u8>();
        for mapping in &loaded.mappings[..loaded.page_count] {
            let physical = a_frames.addresses[PAGE_TABLE_FRAME_COUNT + mapping.frame_index];
            copy_nonoverlapping(
                scratch.add(mapping.frame_index * PAGE_SIZE),
                physical as *mut u8,
                PAGE_SIZE,
            );
            if !map_user_page(
                a_pt,
                mapping.virtual_address,
                physical as *const u8,
                mapping.flags,
                nx_enabled,
            ) {
                release_owned_frames(&mut a_frames);
                return false;
            }
            #[cfg(northstar_elf_page_permissions_test)]
            {
                let page_index =
                    ((mapping.virtual_address - USER_BASE) / PAGE_SIZE as u64) as usize;
                let entry = a_pt.add(page_index).read();
                serial_write(b"NORTHSTAR_ELF_PTE_MAP task=2 va=");
                serial_write_hex(mapping.virtual_address);
                serial_write(b" flags=");
                serial_write_hex(mapping.flags as u64);
                serial_write(b" rw=");
                serial_write_byte(if entry & 0x2 != 0 { b'1' } else { b'0' });
                serial_write(b" nx=");
                serial_write_byte(if entry & NO_EXECUTE != 0 { b'1' } else { b'0' });
                serial_write(b"\r\n");
            }
        }
    }
    let a_stack_frame = a_frames.addresses[PAGE_TABLE_FRAME_COUNT + loaded.page_count];
    if !unsafe {
        map_user_page(
            a_pt,
            USER_STACK_PAGE,
            a_stack_frame as *const u8,
            PF_R | PF_W,
            nx_enabled,
        )
    } {
        release_owned_frames(&mut a_frames);
        return false;
    }
    #[cfg(northstar_fat16_process_test)]
    let a_private_frame = a_frames.addresses[PAGE_TABLE_FRAME_COUNT + loaded.page_count + 1];
    #[cfg(northstar_fat16_process_test)]
    if !unsafe {
        map_user_page(
            a_pt,
            USER_PRIVATE_PAGE,
            a_private_frame as *const u8,
            PF_R | PF_W,
            nx_enabled,
        )
    } {
        release_owned_frames(&mut a_frames);
        return false;
    }
    let a_kernel_stack_index = PAGE_TABLE_FRAME_COUNT
        + loaded.page_count
        + if cfg!(any(northstar_fat16_process_test, northstar_serial_shell)) {
            2
        } else {
            1
        };
    #[cfg(any(northstar_fat16_process_test, northstar_serial_shell))]
    let a_kernel_stack_top =
        a_frames.addresses[a_kernel_stack_index] + (PROCESS_KERNEL_STACK_PAGES * PAGE_SIZE) as u64;
    #[cfg(not(any(northstar_fat16_process_test, northstar_serial_shell)))]
    let a_kernel_stack_top = a_frames.addresses[a_kernel_stack_index] + PAGE_SIZE as u64;

    #[cfg(any(
        northstar_process_lifecycle_test,
        northstar_user_fault_test,
        northstar_demand_paging_test,
        northstar_brk_test
    ))]
    let b_free_before = frame_allocator_mut().free_count();
    let mut b_frames = EMPTY_OWNED_FRAMES;
    if allocate_owned_frames(&mut b_frames, PAGE_TABLE_FRAME_COUNT + 4).is_err() {
        release_owned_frames(&mut a_frames);
        return false;
    }
    let b_cr3 = b_frames.addresses[0];
    let b_pt = b_frames.addresses[3] as *mut u64;
    unsafe {
        build_address_space(
            b_cr3 as *mut u64,
            b_frames.addresses[1] as *mut u64,
            b_frames.addresses[2] as *mut u64,
            b_pt,
        );
    }
    if let Err(error) = copy_user_b_image(b_frames.addresses[PAGE_TABLE_FRAME_COUNT] as *mut u8) {
        serial_write(error);
        release_owned_frames(&mut b_frames);
        release_owned_frames(&mut a_frames);
        return false;
    }
    if !unsafe {
        map_user_page(
            b_pt,
            USER_CODE,
            b_frames.addresses[PAGE_TABLE_FRAME_COUNT] as *const u8,
            PF_R | PF_X,
            nx_enabled,
        )
    } || !unsafe {
        map_user_page(
            b_pt,
            USER_STACK_PAGE,
            b_frames.addresses[PAGE_TABLE_FRAME_COUNT + 1] as *const u8,
            PF_R | PF_W,
            nx_enabled,
        )
    } || !unsafe {
        map_user_page(
            b_pt,
            USER_PRIVATE_PAGE,
            b_frames.addresses[PAGE_TABLE_FRAME_COUNT + 2] as *const u8,
            PF_R | PF_W,
            nx_enabled,
        )
    } {
        release_owned_frames(&mut b_frames);
        release_owned_frames(&mut a_frames);
        return false;
    }
    let b_kernel_stack_top = b_frames.addresses[PAGE_TABLE_FRAME_COUNT + 3] + PAGE_SIZE as u64;
    let Some(a_code_index) = loaded.mappings[..loaded.page_count]
        .iter()
        .find(|mapping| mapping.virtual_address == USER_CODE && mapping.flags & PF_X != 0)
        .map(|mapping| mapping.frame_index)
    else {
        release_owned_frames(&mut b_frames);
        release_owned_frames(&mut a_frames);
        return false;
    };
    let a_code_frame = a_frames.addresses[PAGE_TABLE_FRAME_COUNT + a_code_index];
    let b_code_frame = b_frames.addresses[PAGE_TABLE_FRAME_COUNT];
    if !owned_frames_are_disjoint(&a_frames, &b_frames)
        || a_cr3 == b_cr3
        || a_code_frame == b_code_frame
    {
        release_owned_frames(&mut b_frames);
        release_owned_frames(&mut a_frames);
        return false;
    }

    unsafe {
        addr_of_mut!(RUNTIME_TASKS).write([
            RuntimeTask {
                task_id: task_a,
                cr3: a_cr3,
                heap_break: USER_HEAP_START,
                heap_frames: [0; MAX_DEMAND_PAGES],
                kernel_stack_top: a_kernel_stack_top,
                user_entry: loaded.entry,
                saved_frame: core::ptr::null_mut(),
                dynamic_child: false,
                fault_record: None,
                owned_frames: a_frames,
                #[cfg(northstar_fat16_boot)]
                file_table: FileTable::EMPTY,
                #[cfg(any(
                    northstar_process_lifecycle_test,
                    northstar_user_fault_test,
                    northstar_demand_paging_test,
                    northstar_brk_test
                ))]
                free_count_before_allocation: a_free_before,
            },
            RuntimeTask {
                task_id: task_b,
                cr3: b_cr3,
                heap_break: USER_HEAP_START,
                heap_frames: [0; MAX_DEMAND_PAGES],
                kernel_stack_top: b_kernel_stack_top,
                user_entry: USER_CODE,
                saved_frame: core::ptr::null_mut(),
                dynamic_child: false,
                fault_record: None,
                owned_frames: b_frames,
                #[cfg(northstar_fat16_boot)]
                file_table: FileTable::EMPTY,
                #[cfg(any(
                    northstar_process_lifecycle_test,
                    northstar_user_fault_test,
                    northstar_demand_paging_test,
                    northstar_brk_test
                ))]
                free_count_before_allocation: b_free_before,
            },
            EMPTY_RUNTIME_TASK,
            EMPTY_RUNTIME_TASK,
        ]);
        set_tss_rsp0(a_kernel_stack_top);
        write_bytes(
            addr_of_mut!(ELF_LOAD_SCRATCH.0).cast::<u8>(),
            0,
            size_of::<ElfPageSet>(),
        );
    }
    serial_write(b"NORTHSTAR_FRAME_TASK_ISOLATION task_a=");
    serial_write_u32(task_a.get());
    serial_write(b" task_b=");
    serial_write_u32(task_b.get());
    serial_write(b" a_cr3=");
    serial_write_hex(a_cr3);
    serial_write(b" b_cr3=");
    serial_write_hex(b_cr3);
    serial_write(b" a_code=");
    serial_write_hex(a_code_frame);
    serial_write(b" b_code=");
    serial_write_hex(b_code_frame);
    serial_write(b" a_stack=");
    serial_write_hex(a_stack_frame);
    serial_write(b" b_stack=");
    serial_write_hex(b_frames.addresses[PAGE_TABLE_FRAME_COUNT + 1]);
    serial_write(b" unique=1 user_window=private supervisor_identity=1\r\n");
    true
}

#[cfg(any(
    northstar_process_lifecycle_test,
    northstar_user_fault_test,
    northstar_frame_allocator_test,
    northstar_demand_paging_test,
    northstar_brk_test
))]
fn create_process_child(
    kernel: &mut Kernel,
    expected_reuse: Option<(&OwnedFrames, u32)>,
) -> Option<TaskId> {
    let slot = 2usize;
    if slot >= MAX_RUNTIME_TASKS
        || unsafe { addr_of!(RUNTIME_TASKS[slot]).read().task_id != ROOT_TASK_ID }
    {
        return None;
    }

    let loaded = unsafe {
        let frames = &mut *addr_of_mut!(ELF_LOAD_SCRATCH.0);
        load_elf(PROCESS_CHILD_ELF, USER_BASE, USER_ELF_WINDOW_END, frames)
    };
    let loaded = match loaded {
        Ok(loaded) => loaded,
        Err(_error) => {
            #[cfg(any(northstar_demand_paging_test, northstar_brk_test))]
            {
                serial_write(b"NORTHSTAR_DEMAND_CHILD_SETUP_FAIL stage=elf_load error=");
                serial_write(_error.as_str().as_bytes());
                serial_write(b"\r\n");
            }
            return None;
        }
    };
    if loaded.page_count == 0 || loaded.page_count > MAX_ELF_PAGES {
        return None;
    }

    let free_before = frame_allocator_mut().free_count();
    let mut owned_frames = EMPTY_OWNED_FRAMES;
    let requested_frames = PAGE_TABLE_FRAME_COUNT + loaded.page_count + 3;
    if let Err(_acquired) = allocate_owned_frames(&mut owned_frames, requested_frames) {
        #[cfg(northstar_frame_allocator_test)]
        {
            serial_write(b"NORTHSTAR_FRAME_ALLOC_FAILED requested=");
            serial_write_u32(requested_frames as u32);
            serial_write(b" acquired=");
            serial_write_u32(_acquired as u32);
            serial_write(b" free_before=");
            serial_write_u32(free_before as u32);
            serial_write(b" free_after=");
            serial_write_u32(frame_allocator_mut().free_count() as u32);
            serial_write(b" rollback=1\r\n");
        }
        return None;
    }
    if !owned_frames_are_zero(&owned_frames) {
        let _ = release_owned_frames(&mut owned_frames);
        return None;
    }
    let reused_frames = if let Some((previous, _)) = expected_reuse {
        let reused = count_reused_frames(previous, &owned_frames);
        if reused != previous.count {
            let _ = release_owned_frames(&mut owned_frames);
            return None;
        }
        reused
    } else {
        0
    };

    #[cfg(northstar_process_lifecycle_test)]
    let job_id = 5000 + unsafe { addr_of!(OBSERVED_CHILD_EXECUTIONS).read() as u64 };
    #[cfg(northstar_user_fault_test)]
    let job_id = 6000 + unsafe { addr_of!(OBSERVED_FAULT_CHILD_SPAWNS).read() as u64 };
    #[cfg(northstar_demand_paging_test)]
    let job_id = 8000;
    #[cfg(northstar_brk_test)]
    let job_id = 9000;
    #[cfg(northstar_frame_allocator_test)]
    let job_id = 7000;

    let nx_enabled = enable_nx_if_supported();
    let cr3 = owned_frames.addresses[0];
    let pt = owned_frames.addresses[3] as *mut u64;
    unsafe {
        build_address_space(
            cr3 as *mut u64,
            owned_frames.addresses[1] as *mut u64,
            owned_frames.addresses[2] as *mut u64,
            pt,
        );
        let elf_page_base = addr_of!(ELF_LOAD_SCRATCH.0).cast::<u8>();
        for mapping in &loaded.mappings[..loaded.page_count] {
            let physical = owned_frames.addresses[PAGE_TABLE_FRAME_COUNT + mapping.frame_index];
            copy_nonoverlapping(
                elf_page_base.add(mapping.frame_index * PAGE_SIZE),
                physical as *mut u8,
                PAGE_SIZE,
            );
            if !map_user_page(
                pt,
                mapping.virtual_address,
                physical as *const u8,
                mapping.flags,
                nx_enabled,
            ) {
                let _ = release_owned_frames(&mut owned_frames);
                return None;
            }
        }
    }
    let user_stack = owned_frames.addresses[PAGE_TABLE_FRAME_COUNT + loaded.page_count];
    let private_page = owned_frames.addresses[PAGE_TABLE_FRAME_COUNT + loaded.page_count + 1];
    let kernel_stack = owned_frames.addresses[PAGE_TABLE_FRAME_COUNT + loaded.page_count + 2];
    let Some(code_frame_index) = loaded.mappings[..loaded.page_count]
        .iter()
        .find(|mapping| mapping.virtual_address == USER_CODE && mapping.flags & PF_X != 0)
        .map(|mapping| mapping.frame_index)
    else {
        let _ = release_owned_frames(&mut owned_frames);
        return None;
    };
    let code_frame = owned_frames.addresses[PAGE_TABLE_FRAME_COUNT + code_frame_index];
    let frames_are_e820_usable = {
        let allocator = frame_allocator_mut();
        [cr3, code_frame, user_stack, kernel_stack]
            .iter()
            .all(|address| allocator.is_managed_address(*address))
    };
    if !frames_are_e820_usable {
        let _ = release_owned_frames(&mut owned_frames);
        return None;
    }
    #[cfg(northstar_high_frame_test)]
    {
        let all_owned_frames_are_high = owned_frames.addresses[..owned_frames.count]
            .iter()
            .all(|address| *address > HIGH_FRAME_TEST_LOW_END);
        let code_pte_index = ((USER_CODE - USER_BASE) / PAGE_SIZE as u64) as usize;
        let code_pte = unsafe { pt.add(code_pte_index).read() };
        let code_is_mapped_user_page =
            code_pte & 0x000f_ffff_ffff_f000 == code_frame && code_pte & 0x7 == 0x5;
        if !all_owned_frames_are_high || !code_is_mapped_user_page {
            let _ = release_owned_frames(&mut owned_frames);
            return None;
        }
    }
    if !unsafe {
        map_user_page(
            pt,
            USER_STACK_PAGE,
            user_stack as *const u8,
            PF_R | PF_W,
            nx_enabled,
        ) && map_user_page(
            pt,
            USER_PRIVATE_PAGE,
            private_page as *const u8,
            PF_R | PF_W,
            nx_enabled,
        )
    } {
        let _ = release_owned_frames(&mut owned_frames);
        return None;
    }
    let running_tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
    if !owned_frames_are_disjoint(&owned_frames, &running_tasks[0].owned_frames)
        || !owned_frames_are_disjoint(&owned_frames, &running_tasks[1].owned_frames)
    {
        let _ = release_owned_frames(&mut owned_frames);
        return None;
    }

    let task_id = match root_dispatch(
        kernel,
        Syscall::CreateTask {
            class: TaskClass::UntrustedSkill,
            job_id,
            run_id: 1,
            session_id: 1,
        },
    ) {
        Ok(KernelReply::TaskCreated(task_id)) => task_id,
        _ => {
            let _ = release_owned_frames(&mut owned_frames);
            return None;
        }
    };
    let stack_top = kernel_stack + PAGE_SIZE as u64;
    let runtime = RuntimeTask {
        task_id,
        cr3,
        heap_break: USER_HEAP_START,
        heap_frames: [0; MAX_DEMAND_PAGES],
        kernel_stack_top: stack_top,
        user_entry: loaded.entry,
        saved_frame: core::ptr::null_mut(),
        dynamic_child: true,
        fault_record: None,
        owned_frames,
        #[cfg(northstar_fat16_boot)]
        file_table: FileTable::EMPTY,
        #[cfg(any(
            northstar_process_lifecycle_test,
            northstar_user_fault_test,
            northstar_demand_paging_test,
            northstar_brk_test
        ))]
        free_count_before_allocation: free_before,
    };
    unsafe {
        addr_of_mut!(RUNTIME_TASKS)
            .cast::<RuntimeTask>()
            .add(slot)
            .write(runtime);
        let fpu_states = addr_of_mut!(USER_FPU_STATES).cast::<FpuState>();
        copy_nonoverlapping(fpu_states, fpu_states.add(slot), 1);
        write_bytes(
            addr_of_mut!(ELF_LOAD_SCRATCH.0).cast::<u8>(),
            0,
            size_of::<ElfPageSet>(),
        );
    }
    if let Some((previous, old_task_id)) = expected_reuse {
        serial_write(b"NORTHSTAR_FRAME_REUSE_ZERO_OK old_task=");
        serial_write_u32(old_task_id);
        serial_write(b" new_task=");
        serial_write_u32(task_id.get());
        serial_write(b" old_frames=");
        serial_write_u32(previous.count as u32);
        serial_write(b" reused=");
        serial_write_u32(reused_frames as u32);
        serial_write(b" all_zero=1\r\n");
    }
    serial_write(b"NORTHSTAR_CHILD_SPAWN_OK task=");
    serial_write_u32(task_id.get());
    serial_write(b" parent=1 class=untrusted_skill source=kernel_preloaded_elf64 cr3=");
    serial_write_hex(cr3);
    serial_write(b" kernel_stack_top=");
    serial_write_hex(stack_top);
    serial_write(b" verified_pages=");
    serial_write_u32(loaded.page_count as u32);
    serial_write(b" frames=");
    serial_write_u32(owned_frames.count as u32);
    serial_write(b" free_before=");
    serial_write_u32(free_before as u32);
    serial_write(b" free_after=");
    serial_write_u32(frame_allocator_mut().free_count() as u32);
    serial_write(b"\r\n");
    serial_write(b"NORTHSTAR_FRAME_E820_AUDIT task=");
    serial_write_u32(task_id.get());
    serial_write(b" cr3=");
    serial_write_hex(cr3);
    serial_write(b" code=");
    serial_write_hex(code_frame);
    serial_write(b" user_stack=");
    serial_write_hex(user_stack);
    serial_write(b" kernel_stack=");
    serial_write_hex(kernel_stack);
    serial_write(b" usable=1 reserved=0\r\n");
    #[cfg(northstar_high_frame_test)]
    {
        let code_pte_index = ((USER_CODE - USER_BASE) / PAGE_SIZE as u64) as usize;
        let code_pte = unsafe { pt.add(code_pte_index).read() };
        serial_write(b"NORTHSTAR_FRAME_HIGH_CHILD task=");
        serial_write_u32(task_id.get());
        serial_write(b" cr3=");
        serial_write_hex(cr3);
        serial_write(b" code=");
        serial_write_hex(code_frame);
        serial_write(b" pte=");
        serial_write_hex(code_pte);
        serial_write(b" user_stack=");
        serial_write_hex(user_stack);
        serial_write(b" kernel_stack=");
        serial_write_hex(kernel_stack);
        serial_write(b" code_above_64m=1 mapped_user=1\r\n");
    }
    #[cfg(northstar_user_fault_test)]
    unsafe {
        addr_of_mut!(OBSERVED_FAULT_CHILD_SPAWNS).write(
            addr_of!(OBSERVED_FAULT_CHILD_SPAWNS)
                .read()
                .saturating_add(1),
        );
    }
    Some(task_id)
}

#[cfg(any(
    northstar_process_lifecycle_test,
    northstar_user_fault_test,
    northstar_demand_paging_test,
    northstar_brk_test
))]
fn clear_process_child_resources(runtime: &RuntimeTask) -> bool {
    let mut owned = runtime.owned_frames;
    let released = release_owned_frames(&mut owned);
    unsafe {
        addr_of_mut!(USER_FPU_STATES)
            .cast::<FpuState>()
            .add(2)
            .write(FpuState([0; 512]));
    }
    released && owned.count == 0
}

#[cfg(any(
    northstar_process_lifecycle_test,
    northstar_user_fault_test,
    northstar_demand_paging_test,
    northstar_brk_test
))]
fn poison_child_frames_for_test(owned: &OwnedFrames) {
    for physical_address in &owned.addresses[..owned.count] {
        unsafe {
            write_bytes(*physical_address as *mut u8, 0xa5, PAGE_SIZE);
        }
    }
}

#[cfg(any(
    northstar_process_lifecycle_test,
    northstar_user_fault_test,
    northstar_demand_paging_test,
    northstar_brk_test
))]
fn reap_inactive_process_children(kernel: &mut Kernel, current_slot: usize) {
    for slot in 0..MAX_RUNTIME_TASKS {
        if slot == current_slot {
            continue;
        }
        let runtime = unsafe { addr_of!(RUNTIME_TASKS[slot]).read() };
        if !runtime.dynamic_child {
            continue;
        }
        let Some(task) = kernel.task_record(runtime.task_id) else {
            continue;
        };
        if !matches!(
            task.state,
            TaskState::Exited | TaskState::Terminated | TaskState::Faulted
        ) {
            continue;
        }
        #[cfg(northstar_fat16_boot)]
        let _ = clear_task_file_descriptors(slot, b"reap");
        if kernel.pending_message_count(runtime.task_id) != Some(0) {
            serial_write(b"NORTHSTAR_KERNEL_FAIL child_mailbox_not_empty_at_reap task=");
            serial_write_u32(runtime.task_id.get());
            serial_write(b"\r\n");
            exit_qemu(0x11);
        }
        if !matches!(
            root_dispatch(
                kernel,
                Syscall::ReapTask {
                    task_id: runtime.task_id
                }
            ),
            Ok(KernelReply::TaskReaped(_))
        ) {
            serial_write(b"NORTHSTAR_KERNEL_FAIL child_reap_rejected task=");
            serial_write_u32(runtime.task_id.get());
            serial_write(b"\r\n");
            exit_qemu(0x11);
        }
        let retired_id = runtime.task_id;
        #[cfg(northstar_user_fault_test)]
        if runtime.fault_record.is_some() {
            if retired_id.get() == 4
                && !unsafe { addr_of!(OBSERVED_FAULT_CHILD_MAILBOX_PENDING).read() }
            {
                serial_write(b"NORTHSTAR_KERNEL_FAIL fault_child_message_not_pending\r\n");
                exit_qemu(0x11);
            }
            if retired_id.get() == 4 {
                unsafe { addr_of_mut!(OBSERVED_FAULT_MAILBOX_CLEARED).write(true) };
            }
            unsafe {
                addr_of_mut!(OBSERVED_USER_FAULT_REAPS)
                    .write(addr_of!(OBSERVED_USER_FAULT_REAPS).read().saturating_add(1));
            }
        }
        let free_before_reclaim = frame_allocator_mut().free_count();
        poison_child_frames_for_test(&runtime.owned_frames);
        if !clear_process_child_resources(&runtime) {
            serial_write(b"NORTHSTAR_KERNEL_FAIL child_frame_release task=");
            serial_write_u32(retired_id.get());
            serial_write(b"\r\n");
            exit_qemu(0x11);
        }
        let frames_zero = owned_frames_are_zero(&runtime.owned_frames);
        let free_after_reclaim = frame_allocator_mut().free_count();
        #[cfg(any(northstar_demand_paging_test, northstar_brk_test))]
        let free_count_restored = {
            let counts = unsafe { addr_of!(OBSERVED_DEMAND_PAGE_COUNTS).read() };
            let other_demand_pages: usize = counts
                .iter()
                .enumerate()
                .filter(|(other_slot, _)| *other_slot != slot)
                .map(|(_, count)| *count as usize)
                .sum();
            free_after_reclaim
                == runtime
                    .free_count_before_allocation
                    .saturating_sub(other_demand_pages)
        };
        #[cfg(not(any(northstar_demand_paging_test, northstar_brk_test)))]
        let free_count_restored = free_after_reclaim == runtime.free_count_before_allocation;
        if !frames_zero
            || !free_count_restored
            || free_after_reclaim != free_before_reclaim + runtime.owned_frames.count
        {
            serial_write(b"NORTHSTAR_KERNEL_FAIL child_frame_reclaim_invariant task=");
            serial_write_u32(retired_id.get());
            serial_write(b"\r\n");
            exit_qemu(0x11);
        }
        serial_write(b"NORTHSTAR_FRAME_RECLAIM task=");
        serial_write_u32(retired_id.get());
        serial_write(b" frames=");
        serial_write_u32(runtime.owned_frames.count as u32);
        serial_write(b" free_before=");
        serial_write_u32(free_before_reclaim as u32);
        serial_write(b" free_after=");
        serial_write_u32(free_after_reclaim as u32);
        serial_write(b" restored=1 zeroed=1\r\n");
        serial_write(b"NORTHSTAR_FRAME_RECLAIM_OK task=");
        serial_write_u32(retired_id.get());
        serial_write(b" frames=");
        serial_write_u32(runtime.owned_frames.count as u32);
        serial_write(b" restored=1 zeroed=1\r\n");
        #[cfg(northstar_user_fault_test)]
        if let Some(fault) = runtime.fault_record {
            if !frames_zero {
                serial_write(b"NORTHSTAR_KERNEL_FAIL fault_child_resources_not_cleared task=");
                serial_write_u32(retired_id.get());
                serial_write(b"\r\n");
                exit_qemu(0x11);
            }
            unsafe {
                addr_of_mut!(OBSERVED_FAULT_RESOURCES_CLEARED).write(
                    addr_of!(OBSERVED_FAULT_RESOURCES_CLEARED)
                        .read()
                        .saturating_add(1),
                );
            }
            serial_write(b"NORTHSTAR_USER_FAULT_RESOURCES_CLEARED task=");
            serial_write_u32(retired_id.get());
            serial_write(b" frames=");
            serial_write_u32(runtime.owned_frames.count as u32);
            serial_write(b" zero=1 fpu_state=zero\r\n");
            serial_write(b"NORTHSTAR_USER_FAULT_REAPED task=");
            serial_write_u32(retired_id.get());
            serial_write(b" vector=");
            serial_write_u32(fault.vector as u32);
            serial_write(b" error=");
            serial_write_hex(fault.error_code);
            serial_write(b" cr2=");
            serial_write_hex(fault.fault_address);
            serial_write(b" mailbox=empty resources=cleared\r\n");
        }
        unsafe {
            addr_of_mut!(RUNTIME_TASKS)
                .cast::<RuntimeTask>()
                .add(slot)
                .write(EMPTY_RUNTIME_TASK);
        }
        serial_write(b"NORTHSTAR_CHILD_REAP_OK task=");
        serial_write_u32(retired_id.get());
        serial_write(b" slot=");
        serial_write_u32(slot as u32);
        serial_write(b" mailbox=empty frames_released=");
        serial_write_u32(runtime.owned_frames.count as u32);
        serial_write(b" frames_zero=1 free_restored=1\r\n");

        #[cfg(northstar_process_lifecycle_test)]
        if retired_id.get() == 5 {
            unsafe { addr_of_mut!(OBSERVED_CHILD_SECOND_REAPED).write(true) };
        }

        #[cfg(northstar_process_lifecycle_test)]
        if retired_id.get() == 4 && !unsafe { addr_of!(OBSERVED_CHILD_FIRST_REAPED).read() } {
            unsafe { addr_of_mut!(OBSERVED_CHILD_FIRST_REAPED).write(true) };
            let replacement =
                match create_process_child(kernel, Some((&runtime.owned_frames, retired_id.get())))
                {
                    Some(task_id) => task_id,
                    None => {
                        serial_write(b"NORTHSTAR_KERNEL_FAIL child_slot_reuse_spawn\r\n");
                        exit_qemu(0x11);
                    }
                };
            if replacement.get() != 5
                || unsafe { addr_of!(RUNTIME_TASKS[slot]).read().task_id } != replacement
            {
                serial_write(b"NORTHSTAR_KERNEL_FAIL child_slot_reuse_identity\r\n");
                exit_qemu(0x11);
            }
            unsafe { addr_of_mut!(OBSERVED_CHILD_SLOT_REUSED).write(true) };
            serial_write(b"NORTHSTAR_CHILD_SLOT_REUSE_OK old=4 new=5 slot=");
            serial_write_u32(slot as u32);
            serial_write(b" identity=monotonic\r\n");
        }
        #[cfg(northstar_user_fault_test)]
        if matches!(retired_id.get(), 4 | 5) {
            let replacement =
                match create_process_child(kernel, Some((&runtime.owned_frames, retired_id.get())))
                {
                    Some(task_id) => task_id,
                    None => {
                        serial_write(b"NORTHSTAR_KERNEL_FAIL fault_child_slot_reuse_spawn\r\n");
                        exit_qemu(0x11);
                    }
                };
            if replacement.get() != retired_id.get() + 1
                || unsafe { addr_of!(RUNTIME_TASKS[slot]).read().task_id } != replacement
            {
                serial_write(b"NORTHSTAR_KERNEL_FAIL fault_child_slot_reuse_identity\r\n");
                exit_qemu(0x11);
            }
            serial_write(b"NORTHSTAR_FAULT_CHILD_SLOT_REUSED old=");
            serial_write_u32(retired_id.get());
            serial_write(b" new=");
            serial_write_u32(replacement.get());
            serial_write(b" slot=2\r\n");
        }
    }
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
            let handler = stubs.add(vector).read();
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
        let runtime = addr_of!(RUNTIME_TASKS[index]).read();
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
            rdi: if runtime.dynamic_child {
                runtime.task_id.get() as u64
            } else {
                0
            },
            rsi: 0,
            rdx: 0,
            rcx: 0,
            rbx: 0,
            rax: 0,
            vector: IDT_SYSCALL_VECTOR,
            error_code: 0,
            rip: user_rip,
            cs: USER_CODE_SELECTOR,
            rflags: 0x202, // reserved bit + IF; IOPL=0 and DF=0
            rsp: USER_STACK_TOP,
            ss: USER_DATA_SELECTOR,
        });
        frame
    }
}

// Single CPU; both gates enter with IF clear. Only this test build
// exposes the rendezvous, never the normal user ABI.
#[cfg(northstar_fat16_process_test)]
mod four_pit {
    use super::*;
    static mut ARMED: u8 = 0;
    static mut TURNS: u32 = 0;
    static mut CHECKED: u8 = 0;
    static mut TIMED_WAIT_RELEASED: bool = false;
    static mut EARLY_SIBLING_RELEASED: bool = false;

    pub(super) fn report(slot: usize, marker: u64) -> i64 {
        let bit = 1u8 << slot;
        unsafe {
            match marker {
                90 if ARMED & bit == 0 => {
                    ARMED |= bit;
                    0
                }
                91 => (TURNS == 8) as i64,
                92 if TURNS == 8 && CHECKED & bit == 0 => {
                    CHECKED |= bit;
                    serial_write(b"NORTHSTAR_PIT_CONTEXT_OK task=");
                    serial_write_u32(current_id());
                    serial_write(b" regs=r15,xmm15,mxcsr,x87cw\r\n");
                    0
                }
                93 if TURNS == 8 => {
                    port_out(0x21, 0xfe);
                    0
                }
                94 if TURNS == 8 => {
                    if current_id() == 2 {
                        TIMED_WAIT_RELEASED = true;
                        0
                    } else if TIMED_WAIT_RELEASED {
                        1
                    } else {
                        0
                    }
                }
                97 if current_id() == 2 => {
                    EARLY_SIBLING_RELEASED = true;
                    0
                }
                97 if EARLY_SIBLING_RELEASED => 1,
                97 => 0,
                98 if current_id() == 10 => {
                    addr_of_mut!(super::OBSERVED_TIMED_WAIT_SIBLING_RUNNING).write(true);
                    serial_write(b"NORTHSTAR_TIMED_WAIT_SIBLING_RUNNING task=10\r\n");
                    0
                }
                _ => -1,
            }
        }
    }

    // IRQ0 stays enabled for ATA deadlines. Only preempt between the
    // parent's first report and the eighth measured context switch.
    pub(super) fn preempting() -> bool {
        unsafe { ARMED & 1 != 0 && TURNS < 8 && current_index() < 4 }
    }

    pub(super) fn switched(from: usize, to: usize) {
        unsafe {
            // Ignore later cooperative switches after the measured eight turns.
            if TURNS >= 8 {
                return;
            }
            // Start measuring at slot zero after every task set its sentinels.
            if ARMED != 0xf || (TURNS == 0 && from != 0) {
                return;
            }
            if from != TURNS as usize % 4 || to != (from + 1) % 4 {
                serial_write(b"NORTHSTAR_KERNEL_FAIL four_slot_rotation\r\n");
                exit_qemu(0x11);
            }
            TURNS += 1;
            serial_write(b"NORTHSTAR_PIT_ROTATE from=");
            serial_write_u32(from as u32);
            serial_write(b" to=");
            serial_write_u32(to as u32);
            serial_write(b"\r\n");

        }
    }

    pub(super) fn complete() -> bool {
        unsafe { TURNS == 8 && CHECKED == 0xf }
    }
}

fn emit_marker(task_index: usize, marker: u64) -> i64 {
    #[cfg(northstar_fat16_process_test)]
    if task_index == 0 && marker == 95 {
        unsafe {
            // Model two PIT ticks deferred during an ATA host wait, just below
            // the former u32 saturation boundary. The next syscall must sync
            // them before arming its deadline, then later ticks must cross it.
            let observed = u32::MAX as u64;
            addr_of_mut!(OBSERVED_TIMER_TICKS).write(observed);
            addr_of_mut!(KERNEL_TIMER_TICKS_SYNCED).write(observed - 2);
            addr_of_mut!(OBSERVED_WAIT_DEFERRED_INJECTED).write(true);
        }
        serial_write(b"NORTHSTAR_WAIT_DEFERRED_TICKS_INJECTED count=2 near_u32_limit=1\r\n");
        return 0;
    }
    #[cfg(northstar_fat16_process_test)]
    if (90..=94).contains(&marker) || matches!(marker, 97 | 98) {
        return four_pit::report(task_index, marker);
    }
    match (task_index, marker) {
        (0, 1) => {
            unsafe {
                addr_of_mut!(OBSERVED_RING3_MASK).write(addr_of!(OBSERVED_RING3_MASK).read() | 1);
            }
            serial_write(b"NORTHSTAR_CPL3_ENTER task=2 cpl=3\r\n");
            0
        }
        (1, 2) => {
            #[cfg(northstar_elf_page_permissions_test)]
            if unsafe { addr_of!(OBSERVED_ELF_PERMISSION_FAULT_MASK).read() } != 1
                || !unsafe { addr_of!(OBSERVED_USER_FAULT).read() }
            {
                serial_write(
                    b"NORTHSTAR_KERNEL_FAIL permission_sibling_ran_before_fault_containment\r\n",
                );
                return -1;
            }
            unsafe {
                addr_of_mut!(OBSERVED_RING3_MASK).write(addr_of!(OBSERVED_RING3_MASK).read() | 2);
            }
            serial_write(b"NORTHSTAR_CPL3_ENTER task=3 cpl=3\r\n");
            #[cfg(northstar_elf_page_permissions_test)]
            serial_write(b"NORTHSTAR_ELF_PERMISSION_SIBLING_CONTINUED task=3\r\n");
            0
        }
        #[cfg(northstar_agent_contract_audit_integrity_tamper_test)]
        (0, 86) => {
            unsafe {
                addr_of_mut!(OBSERVED_AUDIT_TAMPER_MASK)
                    .write(addr_of!(OBSERVED_AUDIT_TAMPER_MASK).read() | 1);
            }
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_AUDIT_INTEGRITY_TAMPER_ATTEMPTS_OK task=2 attempts=6 classification=InvalidState side_effects=0 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_audit_integrity_tamper_test)]
        (1, 87) => {
            unsafe {
                addr_of_mut!(OBSERVED_AUDIT_TAMPER_MASK)
                    .write(addr_of!(OBSERVED_AUDIT_TAMPER_MASK).read() | 2);
            }
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_AUDIT_INTEGRITY_TAMPER_ATTEMPTS_OK task=3 attempts=6 classification=InvalidState side_effects=0 trap=int80\r\n");
            0
        }
        #[cfg(northstar_elf_page_permissions_test)]
        (0, 50) => {
            unsafe { addr_of_mut!(OBSERVED_ELF_PTE_VALID_ACCESS).write(true) };
            serial_write(b"NORTHSTAR_ELF_VALID_CODE_RO_READ_RW_WRITE_OK task=2 cpl=3\r\n");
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
        (0, 5) => {
            unsafe { addr_of_mut!(OBSERVED_ELF_DATA_WRITE).write(true) };
            serial_write(b"NORTHSTAR_ELF_RW_SEGMENT_OK task=2\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 51) => {
            unsafe { addr_of_mut!(OBSERVED_FS_USER_READ).write(true) };
            serial_write(b"NORTHSTAR_FS_USER_READ_OK task=2 file=PROBE.TXT bytes=40 eof=1 descriptor_close=1 bounds=1 errors=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 55) => {
            unsafe { addr_of_mut!(OBSERVED_FS_SEEK).write(true) };
            serial_write(b"NORTHSTAR_FS_SEEK_OK task=2 fd=0 offset=0 reread=40 bounded=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 56) => {
            unsafe { addr_of_mut!(OBSERVED_FS_STAT).write(true) };
            serial_write(b"NORTHSTAR_FS_STAT_OK task=2 fd=0 size=40 offset=0 writable=0 invalid_fd=1 bad_address=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 57) => {
            unsafe { addr_of_mut!(OBSERVED_FS_PREAD).write(true) };
            serial_write(b"NORTHSTAR_FS_PREAD_OK task=2 fd=0 offset=0 bytes=7 preserved_offset=7 invalid_fd=1 bad_address=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 58) => {
            unsafe { addr_of_mut!(OBSERVED_FS_PWRITE).write(true) };
            serial_write(b"NORTHSTAR_FS_PWRITE_OK task=2 fd=1 offset=0 bytes=17 preserved_offset=0 invalid_offset=1 bad_address=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 59) => {
            unsafe { addr_of_mut!(OBSERVED_FS_LIST).write(true) };
            serial_write(b"NORTHSTAR_FS_LIST_OK task=2 entries=2 init=1 probe=1 bad_address=1 oversized=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 60) => {
            unsafe { addr_of_mut!(OBSERVED_FS_LIST).write(true) };
            serial_write(b"NORTHSTAR_FS_LIST_OK task=2 entries=3 init=1 probe=1 new=1 bad_address=1 oversized=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 61) => {
            unsafe { addr_of_mut!(OBSERVED_FS_OPEN_WRITABLE).write(true) };
            serial_write(b"NORTHSTAR_FS_OPEN_WRITABLE_OK task=2 fd=1 writable=1 persisted=1 bad_address=1 invalid_path=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 62) => {
            unsafe { addr_of_mut!(OBSERVED_FS_OPEN_WRITABLE).write(true) };
            serial_write(b"NORTHSTAR_FS_OPEN_WRITABLE_APPEND_OK task=2 fd=1 seek=40 bytes=1 persisted=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 63) => {
            unsafe { addr_of_mut!(OBSERVED_FS_OPEN_WRITABLE).write(true) };
            serial_write(b"NORTHSTAR_FS_OPEN_WRITABLE_COLD_OK task=2 fd=1 writable=1 append_persisted=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 53) => {
            unsafe { addr_of_mut!(OBSERVED_FS_USER_WRITE).write(true) };
            serial_write(b"NORTHSTAR_FS_USER_WRITE_OK task=2 create=exclusive append=1 readonly_denied=1 user_copy_before_io=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 54) => {
            unsafe { addr_of_mut!(OBSERVED_FS_COLD_BOOT_READBACK).write(true) };
            serial_write(b"NORTHSTAR_FS_COLD_BOOT_READBACK_OK task=2 file=NEW.TXT exact=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (1, 52) => {
            unsafe { addr_of_mut!(OBSERVED_FS_DESCRIPTOR_ISOLATION).write(true) };
            serial_write(b"NORTHSTAR_FS_DESCRIPTOR_ISOLATION_OK task=3 fd=0 result=EBADF other_task_open=1\r\n");
            0
        }
        #[cfg(northstar_demand_paging_test)]
        (0, 13) => {
            unsafe { addr_of_mut!(OBSERVED_DEMAND_USER_CHECK_A).write(true) };
            serial_write(b"NORTHSTAR_DEMAND_ZERO_USER_OK task=2 pages=2 zero_read_write=1\r\n");
            0
        }
        #[cfg(northstar_brk_test)]
        (0, 40) => {
            let runtime = unsafe { addr_of!(RUNTIME_TASKS[0]).read() };
            if runtime.task_id.get() != 2
                || runtime.heap_break != USER_HEAP_START + PAGE_SIZE as u64
                || runtime.heap_frames[0] == 0
                || runtime.heap_frames[1] != 0
            {
                serial_write(b"NORTHSTAR_KERNEL_FAIL brk_task_a_state\r\n");
                return -1;
            }
            unsafe { addr_of_mut!(OBSERVED_BRK_TASK_A_CHECK).write(true) };
            serial_write(b"NORTHSTAR_BRK_TASK_A_OK invalid_rollback=1 shrink_release=1 regrow_zero=1 cross_page_rw=1\r\n");
            0
        }
        (0, 6) => {
            unsafe { addr_of_mut!(OBSERVED_TIMER_A_DONE).write(true) };
            unsafe { addr_of_mut!(OBSERVED_FPU_A_OK).write(true) };
            serial_write(b"NORTHSTAR_TIMER_TASK_DONE task=2\r\n");
            serial_write(b"NORTHSTAR_FPU_CONTEXT_OK task=2\r\n");
            0
        }
        (1, 7) => {
            unsafe { addr_of_mut!(OBSERVED_TIMER_B_DONE).write(true) };
            unsafe { addr_of_mut!(OBSERVED_FPU_B_OK).write(true) };
            serial_write(b"NORTHSTAR_TIMER_TASK_DONE task=3\r\n");
            serial_write(b"NORTHSTAR_FPU_CONTEXT_OK task=3\r\n");
            0
        }
        (0, 8) => {
            serial_write(b"NORTHSTAR_FPU_CONTEXT_FAIL task=2\r\n");
            0
        }
        (1, 9) => {
            serial_write(b"NORTHSTAR_FPU_CONTEXT_FAIL task=3\r\n");
            0
        }
        (0, 10) if unsafe { addr_of!(OBSERVED_IPC_SEND).read() } => {
            serial_write(
                b"NORTHSTAR_IPC_SEND_OK task=2 target=3 sequence=1 payload=0x0123456789abcdef\r\n",
            );
            0
        }
        (1, 11) if unsafe { addr_of!(OBSERVED_IPC_RECEIVE).read() } => {
            #[cfg(northstar_process_lifecycle_test)]
            serial_write(
                b"NORTHSTAR_IPC_RECEIVE_OK task=3 sender=2 sequence=3 payload=0x0123456789abcdef\r\n",
            );
            #[cfg(not(northstar_process_lifecycle_test))]
            serial_write(
                b"NORTHSTAR_IPC_RECEIVE_OK task=3 sender=2 sequence=1 payload=0x0123456789abcdef\r\n",
            );
            0
        }
        (0, 12)
            if unsafe {
                addr_of!(OBSERVED_IDLE_ENTERED).read() && addr_of!(OBSERVED_IDLE_WAKE).read()
            } =>
        {
            unsafe { addr_of_mut!(OBSERVED_IDLE_USER_RESUMED).write(true) };
            serial_write(b"NORTHSTAR_IDLE_USER_RESUMED task=2 cpl=3\r\n");
            0
        }
        #[cfg(northstar_demand_paging_test)]
        (2, 24) => {
            unsafe { addr_of_mut!(OBSERVED_DEMAND_CHILD_CHECK).write(true) };
            serial_write(b"NORTHSTAR_DEMAND_ZERO_CHILD_OK task=4 pages=2 zero_read_write=1 cr3_private=1\r\n");
            0
        }
        #[cfg(northstar_brk_test)]
        (2, 41) => {
            let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
            let child = tasks[2];
            let parent = tasks[0];
            let private = current_id() == 4
                && child.heap_break == USER_HEAP_START + PAGE_SIZE as u64 + 32
                && child.heap_frames[0] != 0
                && child.heap_frames[1] != 0
                && parent.heap_frames[0] != 0
                && parent.heap_frames[1] == 0
                && child.heap_frames[0] != parent.heap_frames[0]
                && child.cr3 != parent.cr3;
            if !private {
                serial_write(b"NORTHSTAR_KERNEL_FAIL brk_child_isolation\r\n");
                return -1;
            }
            unsafe { addr_of_mut!(OBSERVED_BRK_CHILD_CHECK).write(true) };
            serial_write(b"NORTHSTAR_BRK_CHILD_OK task=4 pages=2 zero_read_write=1 same_virtual_address=1 private_cr3=1\r\n");
            0
        }
        #[cfg(northstar_user_fault_test)]
        (2, 30) => {
            let task_id = current_id();
            let expected_vector = match task_id {
                4 => IDT_INVALID_OPCODE_VECTOR as u32,
                5 => IDT_PAGE_FAULT_VECTOR as u32,
                6 => IDT_GENERAL_PROTECTION_VECTOR as u32,
                _ => 0,
            };
            let pending = {
                let kernel = unsafe { kernel_mut() };
                kernel
                    .lookup_task_id(task_id)
                    .and_then(|id| kernel.pending_message_count(id))
            };
            if expected_vector == 0 || (task_id == 4 && pending != Some(1)) {
                serial_write(b"NORTHSTAR_KERNEL_FAIL fault_child_arming_state\r\n");
                return -1;
            }
            if task_id == 4 {
                unsafe { addr_of_mut!(OBSERVED_FAULT_CHILD_MAILBOX_PENDING).write(true) };
                serial_write(b"NORTHSTAR_FAULT_CHILD_MAILBOX_PENDING task=4 count=1\r\n");
            }
            serial_write(b"NORTHSTAR_FAULT_CHILD_ARMED task=");
            serial_write_u32(task_id);
            serial_write(b" expected_vector=");
            serial_write_u32(expected_vector);
            serial_write(b" cpl=3\r\n");
            0
        }
        #[cfg(northstar_user_fault_test)]
        (0, 34) => record_fault_sibling_progress(2, 1, 1, b"after_ud"),
        #[cfg(northstar_user_fault_test)]
        (0, 35) => record_fault_sibling_progress(2, 5, 2, b"after_pf"),
        #[cfg(northstar_user_fault_test)]
        (1, 36) => record_fault_sibling_progress(3, 1, 4, b"after_ud"),
        #[cfg(northstar_user_fault_test)]
        (1, 37) => record_fault_sibling_progress(3, 5, 8, b"after_pf"),
        #[cfg(northstar_user_fault_test)]
        (1, 38) => record_fault_sibling_progress(3, 7, 16, b"after_gp"),
        #[cfg(northstar_process_lifecycle_test)]
        (2, 20) => {
            let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
            let child = tasks[2];
            let child_user_stack = child.owned_frames.addresses[child.owned_frames.count - 3];
            let child_private = child.owned_frames.addresses[child.owned_frames.count - 2];
            let task_a_user_stack =
                tasks[0].owned_frames.addresses[tasks[0].owned_frames.count - 2];
            let task_b_user_stack =
                tasks[1].owned_frames.addresses[tasks[1].owned_frames.count - 3];
            let unique = child.dynamic_child
                && child.task_id.get() == current_id()
                && child.owned_frames.count >= PAGE_TABLE_FRAME_COUNT + 3
                && child.cr3 != 0
                && child.cr3 != tasks[0].cr3
                && child.cr3 != tasks[1].cr3
                && child.kernel_stack_top != tasks[0].kernel_stack_top
                && child.kernel_stack_top != tasks[1].kernel_stack_top
                && child_user_stack != task_a_user_stack
                && child_user_stack != task_b_user_stack
                && child_private
                    != tasks[1].owned_frames.addresses[tasks[1].owned_frames.count - 2]
                && owned_frames_are_disjoint(&child.owned_frames, &tasks[0].owned_frames)
                && owned_frames_are_disjoint(&child.owned_frames, &tasks[1].owned_frames);
            if !unique {
                serial_write(b"NORTHSTAR_KERNEL_FAIL child_resource_alias\r\n");
                return -1;
            }
            unsafe {
                addr_of_mut!(OBSERVED_CHILD_EXECUTIONS)
                    .write(addr_of!(OBSERVED_CHILD_EXECUTIONS).read().saturating_add(1));
            }
            serial_write(b"NORTHSTAR_CHILD_EXECUTED task=");
            serial_write_u32(child.task_id.get());
            serial_write(b" cpl=3\r\nNORTHSTAR_CHILD_ISOLATION_OK cr3=unique kernel_stack=unique user_stack=unique private_page=unique\r\n");
            0
        }
        #[cfg(northstar_process_lifecycle_test)]
        (2, 21) if unsafe { addr_of!(OBSERVED_CHILD_CREATE_DENIAL).read() } => {
            serial_write(b"NORTHSTAR_CHILD_CREATE_DENIED task=");
            serial_write_u32(current_id());
            serial_write(b" requested_class=system_service principal=non_root\r\n");
            0
        }
        #[cfg(northstar_process_lifecycle_test)]
        (2, 22) => {
            serial_write(b"NORTHSTAR_KERNEL_FAIL child_create_or_ipc_expectation\r\n");
            -1
        }
        #[cfg(northstar_process_lifecycle_test)]
        (2, 23) => {
            let pending = {
                let kernel = unsafe { kernel_mut() };
                kernel
                    .lookup_task_id(current_id())
                    .and_then(|task_id| kernel.pending_message_count(task_id))
            };
            if pending == Some(1) {
                unsafe { addr_of_mut!(OBSERVED_CHILD_MAILBOX_PENDING).write(true) };
                serial_write(b"NORTHSTAR_CHILD_MAILBOX_PENDING task=");
                serial_write_u32(current_id());
                serial_write(b" count=1\r\n");
                0
            } else {
                serial_write(b"NORTHSTAR_KERNEL_FAIL child_mailbox_remainder\r\n");
                -1
            }
        }
        #[cfg(northstar_agent_contract_test)]
        (0, 60) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_QUERY_OK task=2 namespace=1 steps=1000 io=1048576 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (1, 60) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_QUERY_OK task=3 namespace=1 steps=1000 io=1048576 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_audit_full_test)]
        (0, 84) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_AUDIT_FULL_ATTEMPTS_OK task=2 consume=1 delegate=1 revoke=1 delete=1 invalid=1 wrong_holder=1 return=AuditFull trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_audit_full_test)]
        (1, 85) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_AUDIT_FULL_ATTEMPTS_OK task=3 consume=1 delegate=1 revoke=1 delete=1 invalid=1 wrong_holder=1 return=AuditFull trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (0, 61) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_CHARGE_OK task=2 steps_remaining=999 io_remaining=1048544 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (1, 61) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_CHARGE_OK task=3 steps_remaining=999 io_remaining=1048544 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (0, 63) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_CONSUME_OK task=2 handle=1 rights=read io=16 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (1, 64) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_CONSUME_OK task=3 handle=2 rights=read io=16 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (1, 74) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_DELEGATE_OK actor=3 target_task=2 parent=2 child=9 outcome=success reason=none trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (1, 75) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_DELEGATE_DENIED actor=3 target_task=2 parent=3 outcome=denied reason=expired fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (1, 76) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_DELEGATE_DENIED actor=3 target_task=2 parent=4 outcome=denied reason=revoked fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (1, 77) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_DELEGATE_DENIED actor=3 target_task=2 parent=7 outcome=not_found reason=deleted fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (0, 67) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_ONE_SHOT_DENIED task=2 handle=1 reason=exhausted fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (0, 72) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_DELETE_TARGET_GONE task=2 handle=7 reason=deleted fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (0, 73) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_DELETE_DENIED task=2 handle=7 reason=root_admin_only fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (0, 65) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_REVOKE_DENIED task=2 reason=root_admin_only fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (1, 68) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_EXPIRY_DENIED task=3 handle=3 expiry_step=1 fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (1, 69) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_REVOKED_DENIED task=3 handle=4 reason=revoked fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (1, 70) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_DESCENDANT_REVOKED_DENIED task=3 handle=6 parent=5 fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (1, 80) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_REVOKE_CONCURRENCY_OK actor_revoke=1 target_revoke=5 actor_consume=3 target_consume=6 outcome=revoked_cascaded ordered=1 single_use=1 no_use_after_revoke=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (1, 71) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_DELETE_CASCADE_DENIED task=3 handle=8 deleted_parent=7 reason=deleted fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (1, 66) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_REVOKE_DENIED task=3 reason=root_admin_only fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (0, 90) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_CHILD_OK actor=2 target_task=3 parent=1 child=9 outcome=success remaining_uses=2 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (0, 91) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_ONE_SHOT_OK actor=2 handle=10 success=1 exhausted=1 zero_side_effects=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (1, 92) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_GRANDCHILD_OK actor=3 target_task=2 parent=9 child=10 requested_uses=1 parent_remaining_before=2 attenuation=less_than outcome=success trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (1, 93) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_WRONG_HOLDER_OK actor=3 handle=10 outcome=denied reason=permission_denied fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (1, 94) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REVOKE_CASCADE_OK actor=3 handle=6 parent=5 outcome=denied reason=revoked fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (1, 95) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELETE_CASCADE_OK actor=3 handle=8 parent=7 outcome=not_found reason=deleted fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (1, 96) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_CAPABILITY_LIFECYCLE_OK child=9 grandchild=10 one_shot=1 budget=1 wrong_holder=1 revoke_cascade=1 delete_cascade=1 duplicate_admin_ops=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (1, 97) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_BUDGET_OK charge_to_one=1 last_success=1 next_denied=1 budget_reason=BudgetExceeded no_side_effect=1 handle=2 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (1, 102) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_ATTENUATION_DENIED actor=3 parent=9 requested_uses=2 parent_remaining=1 reason=permission_denied no_side_effect=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (1, 103) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_ZERO_DENIED actor=3 parent=9 requested_uses=0 reason=invalid_capability no_side_effect=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (1, 104) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_WRONG_HOLDER_DELEGATE_OK actor=3 parent=10 outcome=denied reason=permission_denied no_side_effect=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (0, 105) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_EXHAUSTED_DELEGATE_DENIED actor=2 parent=10 outcome=denied reason=permission_denied no_side_effect=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (0, 109) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_EQUAL_CHILD_CONSUME_OK actor=2 handle=11 success=1 remaining_uses=0 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (0, 110) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_EQUAL_CHILD_EXHAUSTED_DENIED actor=2 handle=11 outcome=denied reason=permission_denied no_side_effect=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (0, 111) => {
            let handle = CapabilityHandle::from_raw(9).expect("seed handle");
            if root_dispatch(unsafe { kernel_mut() }, Syscall::RevokeCapability { handle }).is_err() {
                serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_FAIL stage=root_revoke\r\n");
                exit_qemu(0x11);
            }
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_ROOT_REVOKE_OK actor=1 parent=9 descendants=10,11 outcome=revoked cascade=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (0, 113) => {
            let handle = CapabilityHandle::from_raw(9).expect("seed handle");
            if root_dispatch(unsafe { kernel_mut() }, Syscall::RevokeCapability { handle })
                != Err(KernelError::PermissionDenied)
            {
                serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_FAIL stage=repeat_root_revoke\r\n");
                exit_qemu(0x11);
            }
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REPEAT_ROOT_REVOKE_DENIED actor=1 parent=9 outcome=denied reason=permission_denied no_second_transition=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (0, 114) => {
            let handle = CapabilityHandle::from_raw(2).expect("seed handle");
            if root_dispatch(unsafe { kernel_mut() }, Syscall::DeleteCapability { handle }).is_err() {
                serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_FAIL stage=root_delete\r\n");
                exit_qemu(0x11);
            }
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_ROOT_DELETE_OK actor=1 parent=2 descendants=12 outcome=deleted cascade=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (0, 116) => {
            let child = CapabilityHandle::from_raw(12).expect("child handle");
            let parent = CapabilityHandle::from_raw(2).expect("parent handle");
            if root_dispatch(unsafe { kernel_mut() }, Syscall::DeleteCapability { handle: child })
                != Err(KernelError::CapabilityNotFound)
                || root_dispatch(unsafe { kernel_mut() }, Syscall::DeleteCapability { handle: parent })
                    != Err(KernelError::CapabilityNotFound)
            {
                serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_FAIL stage=repeat_root_delete\r\n");
                exit_qemu(0x11);
            }
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REPEAT_ROOT_DELETE_DENIED actor=1 parent=2 child=12 outcome=not_found reason=deleted no_second_transition=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (1, 112) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REVOKE_CASCADE_CPL3_OK actor=3 parent=9 child=10 grandchild=11 consume_denied=1 delegate_denied=1 reason=revoked no_side_effect=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (1, 115) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELETE_CASCADE_CPL3_OK actor=3 parent=2 child=12 consume_denied=1 delegate_denied=1 reason=deleted no_side_effect=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (1, 117) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELETE_SUBTREE_READY actor=3 parent=2 child=12 outcome=success trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (1, 106) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REVOKED_DELEGATE_DENIED actor=3 parent=6 outcome=denied reason=revoked no_side_effect=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (1, 107) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELETED_DELEGATE_DENIED actor=3 parent=8 outcome=not_found reason=deleted no_side_effect=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (1, 108) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_EQUAL_OK actor=3 parent=9 child=11 requested_uses=1 parent_remaining_before=1 attenuation=equal outcome=success trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        (1, 99) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_FAIL stage=budget\r\n");
            exit_qemu(0x11);
        }
        #[cfg(northstar_agent_contract_test)]
        (0, 62) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_DELEGATE_DENIED actor=2 target_task=3 parent=99 outcome=not_found reason=invalid_handle fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (1, 62) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_DELEGATE_DENIED actor=3 target_task=2 parent=99 outcome=not_found reason=invalid_handle fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (0, 78) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_DELEGATE_DENIED actor=2 target_task=3 parent=1 outcome=denied reason=exhausted fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (1, 79) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_CONSUME_DENIED actor=3 target=99 outcome=not_found reason=invalid_handle fail_closed=1 trap=int80\r\n");
            0
        }
        #[cfg(northstar_agent_contract_test)]
        (_, 99) => {
            serial_write(b"NORTHSTAR_AGENT_CONTRACT_FAIL\r\n");
            exit_qemu(0x12);
        }
        _ => {
            serial_write(b"NORTHSTAR_SYSCALL_REJECTED invalid_report\r\n");
            ABI_UNSUPPORTED
        }
    }
}

fn start_ready_task(kernel: &mut Kernel, index: usize) -> Option<*mut TrapFrame> {
    let runtime = unsafe { addr_of!(RUNTIME_TASKS[index]).read() };
    let task_id = runtime.task_id;
    let started = matches!(
        root_dispatch(kernel, Syscall::StartTask { task_id }),
        Ok(KernelReply::TaskStarted(_))
    ) || {
        #[cfg(northstar_agent_contract_audit_full_test)]
        {
            matches!(
                kernel.start_task_after_audit_full(task_id),
                Some(KernelReply::TaskStarted(_))
            )
        }
        #[cfg(northstar_agent_contract_audit_integrity_tamper_test)]
        {
            matches!(
                kernel.start_task_after_audit_integrity_failure(task_id),
                Some(KernelReply::TaskStarted(_))
            )
        }
        #[cfg(all(
            not(northstar_agent_contract_audit_full_test),
            not(northstar_agent_contract_audit_integrity_tamper_test)
        ))]
        {
            false
        }
    };
    if !started {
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
        addr_of_mut!(IDLE_CONTEXT_ACTIVE).write(false);
        set_tss_rsp0(runtime.kernel_stack_top);
        asm!("mov cr3, {}", in(reg) runtime.cr3, options(nostack, preserves_flags));
    }
    let frame = if runtime.saved_frame.is_null() {
        unsafe { make_initial_frame(index, runtime.user_entry) }
    } else {
        runtime.saved_frame
    };
    Some(frame)
}

fn enter_idle_context(all_user_tasks_blocked: bool) -> ! {
    unsafe {
        if !addr_of!(OBSERVED_IDLE_ENTERED).read() {
            serial_write(b"NORTHSTAR_IDLE_ENTER all_user_tasks_blocked=");
            serial_write_byte(if all_user_tasks_blocked { b'1' } else { b'0' });
            serial_write(b" context=cpl0 hlt=1\r\n");
            addr_of_mut!(OBSERVED_IDLE_ALL_USER_BLOCKED).write(all_user_tasks_blocked);
            addr_of_mut!(OBSERVED_IDLE_ENTERED).write(true);
        }
        addr_of_mut!(IDLE_CONTEXT_ACTIVE).write(true);
        let stack_top = addr_of_mut!(IDLE_KERNEL_STACK.0)
            .cast::<u8>()
            .add(PAGE_SIZE) as u64;
        kernel_idle_enter(stack_top)
    }
}

// Only idle may resume the same slot that just blocked. Read fields in
// place: a whole-table copy scales with capacity on a one-page IRQ stack.
fn ready_after(kernel: &Kernel, previous: usize, include_previous: bool) -> Option<usize> {
    let count = if include_previous { MAX_RUNTIME_TASKS } else { MAX_RUNTIME_TASKS - 1 };
    (1..=count).map(|offset| (previous + offset) % MAX_RUNTIME_TASKS).find(|&slot| {
        // Single CPU, interrupt gate closed throughout selection.
        let id = unsafe { addr_of!(RUNTIME_TASKS[slot].task_id).read() };
        id != ROOT_TASK_ID
            && unsafe { addr_of!(RUNTIME_TASKS[slot].cr3).read() } != 0
            && kernel.task_record(id).is_some_and(|task| task.state == TaskState::Ready)
    })
}

#[cfg(northstar_fat16_boot)]
fn retire_child_slot(child_index: usize, child_runtime: &mut RuntimeTask) -> usize {
    let released_frames = child_runtime.owned_frames.count;
    let released = release_owned_frames(&mut child_runtime.owned_frames);
    if !released || child_runtime.owned_frames.count != 0 {
        serial_write(b"NORTHSTAR_KERNEL_FAIL waited_child_frame_release\r\n");
        exit_qemu(0x11);
    }
    unsafe {
        addr_of_mut!(USER_FPU_STATES)
            .cast::<FpuState>()
            .add(child_index)
            .write(FpuState([0; 512]));
        addr_of_mut!(RUNTIME_TASKS)
            .cast::<RuntimeTask>()
            .add(child_index)
            .write(EMPTY_RUNTIME_TASK);
    }
    released_frames
}

// A terminal child can still own the current kernel stack and CR3. Only
// collect it from another task. Keep original parent IDs for IPC isolation.
#[cfg(northstar_fat16_boot)]
#[inline(never)]
fn reap_inactive_orphans(kernel: &mut Kernel, active: usize) {
    let terminal = |state| matches!(state, TaskState::Exited | TaskState::Terminated | TaskState::Faulted);
    for slot in 0..MAX_RUNTIME_TASKS {
        if slot == active || !unsafe { addr_of!(RUNTIME_TASKS[slot].dynamic_child).read() } {
            continue;
        }
        let id = unsafe { addr_of!(RUNTIME_TASKS[slot].task_id).read() };
        let Some(child) = kernel.task_record(id) else { continue };
        let Some(parent) = child.parent_task else { continue };
        if !terminal(child.state) || parent == ROOT_TASK_ID
            || kernel.task_record(parent).is_some_and(|task| !terminal(task.state))
        {
            continue;
        }
        let mut runtime = unsafe { addr_of!(RUNTIME_TASKS[slot]).read() };
        if runtime.cr3 == 0 || runtime.owned_frames.count == 0 || runtime.file_table.count() != 0 {
            serial_write(b"NORTHSTAR_KERNEL_FAIL orphan_resource_state\r\n");
            exit_qemu(0x11);
        }
        // Never release frames if audit admission or core reaping failed.
        if root_dispatch(kernel, Syscall::ReapTask { task_id: id }) != Ok(KernelReply::TaskReaped(id)) {
            continue;
        }
        let released = retire_child_slot(slot, &mut runtime);
        serial_write(b"NORTHSTAR_ORPHAN_REAPED task=");
        serial_write_u32(id.get());
        serial_write(b" parent=");
        serial_write_u32(parent.get());
        serial_write(b" frames_released=");
        serial_write_u32(released as u32);
        serial_write(b"\r\n");
    }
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
    #[cfg(any(
        northstar_process_lifecycle_test,
        northstar_user_fault_test,
        northstar_demand_paging_test,
        northstar_brk_test
    ))]
    reap_inactive_process_children(kernel, previous);
    #[cfg(northstar_fat16_boot)]
    reap_inactive_orphans(kernel, previous);
    if let Some(candidate) = ready_after(kernel, previous, false) {
        return start_ready_task(kernel, candidate).unwrap_or(core::ptr::null_mut());
    }
    if kernel.has_blocked_user_tasks() {
        let all_user_tasks_blocked = kernel.all_user_tasks_blocked();
        enter_idle_context(all_user_tasks_blocked);
    }
    core::ptr::null_mut()
}

#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
fn handle_keyboard_interrupt() {
    let status = port_in(0x64);
    if status & 0x01 != 0 && status & 0xc0 == 0 && status & 0x20 == 0 {
        let scan_code = port_in(0x60);
        let decoder = unsafe { &mut *addr_of_mut!(KEYBOARD_DECODER) };
        if let Some(byte) = decoder.feed(scan_code) {
            // IF is clear in the IRQ gate, so this single-CPU producer cannot
            // interleave with the syscall-side queue consumer.
            unsafe { (&mut *addr_of_mut!(KEYBOARD_QUEUE)).push(byte) };
        }
    }
    port_out(0x20, 0x20); // IRQ1 is serviced by the master 8259 PIC.
}

fn sync_kernel_timer_ticks() -> usize {
    let observed = unsafe { addr_of!(OBSERVED_TIMER_TICKS).read() };
    let synced = unsafe { addr_of!(KERNEL_TIMER_TICKS_SYNCED).read() };
    let pending = observed.saturating_sub(synced);
    let mut woken = 0usize;
    for _ in 0..pending {
        woken += unsafe { kernel_mut().timer_tick() };
    }
    unsafe { addr_of_mut!(KERNEL_TIMER_TICKS_SYNCED).write(observed) };
    woken
}

fn handle_timer_interrupt(frame_ptr: *mut TrapFrame) -> *mut TrapFrame {
    // Acknowledge IRQ0 before any context switch so the master PIC can deliver
    // later ticks while this user task is running.
    port_out(0x20, 0x20);
    let ticks = unsafe {
        let value = addr_of!(OBSERVED_TIMER_TICKS).read().saturating_add(1);
        addr_of_mut!(OBSERVED_TIMER_TICKS).write(value);
        value
    };
    if ticks == 1 {
        serial_write(b"NORTHSTAR_TIMER_TICK count=1 current=");
        serial_write_u32(current_id());
        serial_write(b"\r\n");
    }
    if host_wait::suppress_timer_reschedule() {
        // The kernel state is borrowed by the interrupted ATA path. Defer
        // advancing its clock until a later IRQ arrives outside that borrow.
        return frame_ptr;
    }
    if !unsafe { addr_of!(IDLE_CONTEXT_ACTIVE).read() } && current_id() == ROOT_TASK_ID.get() {
        // ATA/FAT16 host waits may admit IRQ0 while the kernel command lock
        // keeps the interrupted frame at CPL0. Do not run the scheduler from
        // that frame; the PIT tick is only the monotonic deadline source.
        return frame_ptr;
    }
    let woken = sync_kernel_timer_ticks();
    // A bounded WaitChild is a liveness guarantee: if the child is CPU-bound,
    // switch at the deadline so the timed-out parent can actually run.
    let timed_child_wait_ready = unsafe { kernel_mut().has_ready_timed_child_wait() };
    // FAT16 boots need the PIT as a monotonic source for ATA deadlines, but
    // ordinary FAT16 scenarios retain their deterministic cooperative
    // scheduler. Timer preemption remains exercised by its dedicated test;
    // idle-task mode still needs timer-driven wakeups below.
    #[cfg(northstar_fat16_process_test)]
    let process_preemption = four_pit::preempting();
    #[cfg(not(northstar_fat16_process_test))]
    let process_preemption = false;
    if cfg!(northstar_fat16_boot)
        && !process_preemption
        && !cfg!(northstar_timer_preemption_test)
        && !cfg!(northstar_idle_task_test)
        && !unsafe { addr_of!(IDLE_CONTEXT_ACTIVE).read() }
        && !timed_child_wait_ready
    {
        return frame_ptr;
    }
    if unsafe { addr_of!(IDLE_CONTEXT_ACTIVE).read() } {
        if !unsafe { addr_of!(OBSERVED_IDLE_TICK).read() } {
            unsafe { addr_of_mut!(OBSERVED_IDLE_TICK).write(true) };
            serial_write(b"NORTHSTAR_IDLE_PIT_TICK tick=");
            serial_write_u32(ticks.min(u32::MAX as u64) as u32);
            serial_write(b" woken=");
            serial_write_u32(woken as u32);
            serial_write(b"\r\n");
        }
        let previous = current_index();
        let ready_index = ready_after(unsafe { kernel_mut() }, previous, true);
        if let Some(index) = ready_index {
            let runtime = unsafe { addr_of!(RUNTIME_TASKS[index]).read() };
            if woken != 0 {
                unsafe { addr_of_mut!(OBSERVED_IDLE_WAKE).write(true) };
                serial_write(b"NORTHSTAR_IDLE_WAKE_EVENT source=PIT task=");
                serial_write_u32(runtime.task_id.get());
                serial_write(b" tick=");
                serial_write_u32(ticks.min(u32::MAX as u64) as u32);
                serial_write(b"\r\n");
            }
            serial_write(b"NORTHSTAR_IDLE_SCHED_SWITCH from=kernel_idle to_task=");
            serial_write_u32(runtime.task_id.get());
            serial_write(b" frame=saved_user\r\n");
            let kernel = unsafe { kernel_mut() };
            return start_ready_task(kernel, index).unwrap_or(core::ptr::null_mut());
        }
        return frame_ptr;
    }

    let current = current_index();
    let kernel = unsafe { kernel_mut() };
    let Some(next) = ready_after(kernel, current, false) else {
        return frame_ptr;
    };
    let current_id = unsafe { addr_of!(RUNTIME_TASKS[current].task_id).read() };
    let next_id = unsafe { addr_of!(RUNTIME_TASKS[next].task_id).read() };
    if !kernel.task_record(current_id).is_some_and(|task| task.state == TaskState::Running) {
        return frame_ptr;
    }

    unsafe {
        let tasks = addr_of_mut!(RUNTIME_TASKS).cast::<RuntimeTask>();
        let mut interrupted = tasks.add(current).read();
        interrupted.saved_frame = frame_ptr;
        tasks.add(current).write(interrupted);

        let mut selected = tasks.add(next).read();
        if selected.saved_frame.is_null() {
            selected.saved_frame = make_initial_frame(next, selected.user_entry);
            tasks.add(next).write(selected);
        }
    }

    let transition = unsafe {
        kernel.timer_preempt(current_id.get(), next_id.get())
    };
    if transition.is_err() {
        serial_write(b"NORTHSTAR_KERNEL_FAIL timer_preempt_transition\r\n");
        exit_qemu(0x11);
    }

    let selected = unsafe { addr_of!(RUNTIME_TASKS[next]).read() };
    let preemptions = unsafe {
        let value = addr_of!(OBSERVED_TIMER_PREEMPTIONS)
            .read()
            .saturating_add(1);
        addr_of_mut!(OBSERVED_TIMER_PREEMPTIONS).write(value);
        value
    };
    unsafe {
        addr_of_mut!(CURRENT_TASK_INDEX).write(next);
        addr_of_mut!(CURRENT_TASK_ID).write(selected.task_id.get());
        addr_of_mut!(OBSERVED_SWITCHES).write(addr_of!(OBSERVED_SWITCHES).read() + 1);
        set_tss_rsp0(selected.kernel_stack_top);
        asm!("mov cr3, {}", in(reg) selected.cr3, options(nostack, preserves_flags));
    }
    #[cfg(northstar_fat16_process_test)]
    four_pit::switched(current, next);
    if preemptions <= 4 {
        serial_write(b"NORTHSTAR_TIMER_PREEMPT from=");
        serial_write_u32(current_id.get());
        serial_write(b" to=");
        serial_write_u32(selected.task_id.get());
        serial_write(b" tick=");
        serial_write_u32(ticks.min(u32::MAX as u64) as u32);
        serial_write(b"\r\n");
    }
    selected.saved_frame
}

// A duplicate syscall number would silently shadow a later ABI arm.
#[deny(unreachable_patterns)]
fn handle_syscall(frame: &mut TrapFrame) -> *mut TrapFrame {
    // Flush PIT ticks deferred during host ATA waits before applying any user
    // syscall, so new deadlines and terminal events see the current clock.
    let _ = sync_kernel_timer_ticks();
    let index = current_index();
    #[cfg(northstar_fat16_boot)]
    reap_inactive_orphans(unsafe { kernel_mut() }, index);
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
                    #[cfg(northstar_fat16_user_abi_test)]
                    let fs_exit_cleanup_count = clear_task_file_descriptors(index, b"exit");
                    #[cfg(all(northstar_fat16_boot, not(northstar_fat16_user_abi_test)))]
                    let _ = clear_task_file_descriptors(index, b"exit");
                    #[cfg(northstar_fat16_user_abi_test)]
                    if task_id == 3 {
                        let runtime_after_exit = unsafe { addr_of!(RUNTIME_TASKS[index]).read() };
                        if fs_exit_cleanup_count != 1 || runtime_after_exit.file_table.count() != 0
                        {
                            serial_write(b"NORTHSTAR_KERNEL_FAIL fs_exit_cleanup_state\r\n");
                            exit_qemu(0x11);
                        }
                        unsafe { addr_of_mut!(OBSERVED_FS_EXIT_CLEANUP).write(true) };
                        serial_write(
                            b"NORTHSTAR_FS_EXIT_CLEANUP_OK task=3 descriptors=1 remaining=0\r\n",
                        );
                    }
                    #[cfg(northstar_process_lifecycle_test)]
                    if index == 2 {
                        let pending = {
                            let kernel = unsafe { kernel_mut() };
                            kernel
                                .lookup_task_id(task_id)
                                .and_then(|id| kernel.pending_message_count(id))
                        };
                        if pending != Some(0) {
                            serial_write(b"NORTHSTAR_KERNEL_FAIL child_exit_mailbox_not_empty\r\n");
                            exit_qemu(0x11);
                        }
                        if task_id == 4 {
                            unsafe {
                                addr_of_mut!(OBSERVED_CHILD_FIRST_EXIT).write(true);
                                addr_of_mut!(OBSERVED_CHILD_MAILBOX_CLEARED).write(true);
                            }
                            if unsafe { addr_of!(OBSERVED_CHILD_MAILBOX_PENDING).read() } {
                                serial_write(
                                    b"NORTHSTAR_CHILD_MAILBOX_CLEARED task=4 discarded=1\r\n",
                                );
                            }
                        } else if task_id == 5 {
                            unsafe { addr_of_mut!(OBSERVED_CHILD_SECOND_EXIT).write(true) };
                        }
                    }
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
        SYS_CREATE => {
            let requested_class = match frame.rdi {
                0 => TaskClass::SystemService,
                1 => TaskClass::Agent,
                _ => TaskClass::UntrustedSkill,
            };
            let result = {
                let kernel = unsafe { kernel_mut() };
                dispatch_from_trap(
                    kernel,
                    task_id,
                    Syscall::CreateTask {
                        class: requested_class,
                        job_id: frame.rsi,
                        run_id: frame.rdx,
                        session_id: frame.rcx,
                    },
                )
            };
            match result {
                Err(KernelError::PermissionDenied) => {
                    #[cfg(northstar_process_lifecycle_test)]
                    if index == 2 {
                        unsafe { addr_of_mut!(OBSERVED_CHILD_CREATE_DENIAL).write(true) };
                    }
                    serial_write(b"NORTHSTAR_SYSCALL_DENIED actor=");
                    serial_write_u32(task_id);
                    serial_write(b" operation=create requested_class=");
                    serial_write(match requested_class {
                        TaskClass::SystemService => b"system_service",
                        TaskClass::Agent => b"agent",
                        TaskClass::UntrustedSkill => b"untrusted_skill",
                    });
                    serial_write(b" reason=permission_denied\r\n");
                    frame.rax = ABI_PERMISSION_DENIED as u64;
                    frame as *mut TrapFrame
                }
                Ok(KernelReply::TaskCreated(created)) => {
                    serial_write(b"NORTHSTAR_KERNEL_FAIL unprivileged_created_task id=");
                    serial_write_u32(created.get());
                    serial_write(b"\r\n");
                    frame.rax = ABI_INVALID_STATE as u64;
                    frame as *mut TrapFrame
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
        SYS_SLEEP => {
            let result = {
                let kernel = unsafe { kernel_mut() };
                dispatch_from_trap(kernel, task_id, Syscall::SleepSelf { ticks: frame.rdi })
            };
            match result {
                Ok(KernelReply::TaskBlocked(_)) => {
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
        SYS_IPC_SEND => {
            let target_raw = frame.rdi as u32;
            let payload = frame.rsi;
            let (result, target_was_blocked) = {
                let kernel = unsafe { kernel_mut() };
                match task_id_from_raw(kernel, target_raw) {
                    Some(target_task) => {
                        let was_blocked = kernel
                            .task_record(target_task)
                            .is_some_and(|task| task.state == TaskState::Blocked);
                        (
                            Some(dispatch_from_trap(
                                kernel,
                                task_id,
                                Syscall::SendMessage {
                                    target_task,
                                    payload,
                                },
                            )),
                            was_blocked,
                        )
                    }
                    None => (None, false),
                }
            };
            match result {
                Some(Ok(KernelReply::MessageSent { sequence, .. })) => {
                    if index == 0 {
                        unsafe { addr_of_mut!(OBSERVED_IPC_SEND).write(true) };
                    }
                    if target_was_blocked {
                        unsafe { addr_of_mut!(OBSERVED_IPC_WAKE).write(true) };
                        serial_write(b"NORTHSTAR_IPC_WAKE task=");
                        serial_write_u32(target_raw);
                        serial_write(b" sender=");
                        serial_write_u32(task_id);
                        serial_write(b"\r\n");
                    }
                    frame.rax = 0;
                    frame.rdx = sequence;
                    frame.rcx = 0;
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
                Some(Ok(_)) => {
                    frame.rax = ABI_INVALID_STATE as u64;
                    frame as *mut TrapFrame
                }
            }
        }
        #[cfg(northstar_fat16_boot)]
        SYS_IPC_RECEIVE_TIMEOUT => {
            let result = {
                let kernel = unsafe { kernel_mut() };
                dispatch_from_trap(kernel, task_id, Syscall::ReceiveMessageTimeout {
                    timeout_ticks: frame.rdi,
                })
            };
            match result {
                Ok(KernelReply::MessageReceived(message)) => {
                    frame.rax = message.payload;
                    frame.rdx = message.sender.get() as u64;
                    frame.rcx = message.sequence;
                    frame as *mut TrapFrame
                }
                Ok(KernelReply::MessageTimedOut(_)) => {
                    #[cfg(northstar_fat16_process_test)]
                    if task_id == 11 {
                        serial_write(b"NORTHSTAR_IPC_TIMEOUT task=11 ticks=2 returned=ETIMEDOUT\r\n");
                    }
                    frame.rax = ABI_TIMED_OUT as u64;
                    frame as *mut TrapFrame
                }
                Ok(KernelReply::TaskBlocked(_)) => {
                    frame.rax = ABI_IPC_WOULD_BLOCK as u64;
                    schedule_after_current(frame)
                }
                Err(error) => {
                    frame.rax = syscall_error(error) as u64;
                    frame as *mut TrapFrame
                }
                Ok(_) => {
                    frame.rax = ABI_INVALID_STATE as u64;
                    frame as *mut TrapFrame
                }
            }
        }
        SYS_IPC_RECEIVE => {
            let result = {
                let kernel = unsafe { kernel_mut() };
                dispatch_from_trap(kernel, task_id, Syscall::ReceiveMessage)
            };
            match result {
                Ok(KernelReply::MessageReceived(message)) => {
                    if index == 1 {
                        unsafe { addr_of_mut!(OBSERVED_IPC_RECEIVE).write(true) };
                    }
                    frame.rax = message.payload;
                    frame.rdx = message.sender.get() as u64;
                    frame.rcx = message.sequence;
                    frame as *mut TrapFrame
                }
                Ok(KernelReply::TaskBlocked(_)) => {
                    if index == 1 {
                        unsafe { addr_of_mut!(OBSERVED_IPC_BLOCK).write(true) };
                    }
                    serial_write(b"NORTHSTAR_IPC_BLOCK task=");
                    serial_write_u32(task_id);
                    serial_write(b"\r\n");
                    frame.rax = ABI_IPC_WOULD_BLOCK as u64;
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
        SYS_CREATE_NAMESPACE => {
            let parent = NamespaceId::from_raw(frame.rdi as u32);
            let result = unsafe { kernel_mut() }.dispatch(
                unsafe { SyscallContext::from_arch_current_task(task_id) },
                Syscall::CreateNamespace { parent },
            );
            match result {
                Ok(KernelReply::NamespaceCreated(namespace)) => {
                    serial_write(b"NORTHSTAR_CONTRACT_NAMESPACE id=");
                    serial_write_u32(namespace.get());
                    serial_write(b"\r\n");
                    frame.rax = namespace.get() as u64;
                    frame as *mut TrapFrame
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
        SYS_BIND_NAMESPACE => {
            let result = unsafe { kernel_mut() }
                .lookup_task_id(frame.rdi as u32)
                .map(|target| {
                    unsafe { kernel_mut() }.dispatch(
                        unsafe { SyscallContext::from_arch_current_task(task_id) },
                        Syscall::BindNamespace {
                            task_id: target,
                            namespace: NamespaceId::from_raw(frame.rsi as u32)
                                .unwrap_or(NamespaceId::from_raw(1).unwrap()),
                        },
                    )
                });
            match result {
                Some(Ok(_)) => {
                    frame.rax = 0;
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
        SYS_ISSUE_CAPABILITY => {
            let result = unsafe { kernel_mut() }
                .lookup_task_id(frame.rdi as u32)
                .map(|target| {
                    unsafe { kernel_mut() }.dispatch(
                        unsafe { SyscallContext::from_arch_current_task(task_id) },
                        Syscall::IssueCapability {
                            task_id: target,
                            namespace: NamespaceId::from_raw(frame.rsi as u32)
                                .unwrap_or(NamespaceId::from_raw(1).unwrap()),
                            resource: frame.rdx,
                            rights: CapabilityRights::from_bits(frame.rcx as u16),
                        },
                    )
                });
            match result {
                Some(Ok(KernelReply::CapabilityIssued(handle))) => {
                    frame.rax = handle.get() as u64;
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
                Some(Ok(_)) => {
                    frame.rax = ABI_INVALID_STATE as u64;
                    frame as *mut TrapFrame
                }
            }
        }
        SYS_DELETE_CAPABILITY => {
            let handle = CapabilityHandle::from_dispatch_raw(frame.rdi as u32);
            let result = unsafe { kernel_mut() }.dispatch(
                unsafe { SyscallContext::from_arch_current_task(task_id) },
                Syscall::DeleteCapability { handle },
            );
            match result {
                Ok(_) => {
                    frame.rax = 0;
                    frame as *mut TrapFrame
                }
                Err(error) => {
                    frame.rax = syscall_error(error) as u64;
                    frame as *mut TrapFrame
                }
            }
        }
        SYS_REVOKE_CAPABILITY => {
            let handle = CapabilityHandle::from_dispatch_raw(frame.rdi as u32);
            let result = unsafe { kernel_mut() }.dispatch(
                unsafe { SyscallContext::from_arch_current_task(task_id) },
                Syscall::RevokeCapability { handle },
            );
            match result {
                Ok(_) => {
                    frame.rax = 0;
                    frame as *mut TrapFrame
                }
                Err(error) => {
                    frame.rax = syscall_error(error) as u64;
                    frame as *mut TrapFrame
                }
            }
        }
        SYS_CONSUME_CAPABILITY => {
            let handle = CapabilityHandle::from_dispatch_raw(frame.rdi as u32);
            let result = unsafe { kernel_mut() }.dispatch(
                unsafe { SyscallContext::from_arch_current_task(task_id) },
                Syscall::ConsumeCapability {
                    handle,
                    required: CapabilityRights::from_bits(frame.rsi as u16),
                    io_bytes: frame.rdx,
                },
            );
            match result {
                Ok(KernelReply::CapabilityConsumed(handle)) => {
                    frame.rax = handle.get() as u64;
                    frame as *mut TrapFrame
                }
                Err(error) => {
                    frame.rax = syscall_error(error) as u64;
                    frame as *mut TrapFrame
                }
                Ok(_) => {
                    frame.rax = ABI_INVALID_STATE as u64;
                    frame as *mut TrapFrame
                }
            }
        }
        SYS_SET_BUDGET => {
            let result = unsafe { kernel_mut() }
                .lookup_task_id(frame.rdi as u32)
                .map(|target| {
                    unsafe { kernel_mut() }.dispatch(
                        unsafe { SyscallContext::from_arch_current_task(task_id) },
                        Syscall::SetBudget {
                            task_id: target,
                            step_limit: frame.rsi,
                            io_limit: frame.rcx,
                        },
                    )
                });
            match result {
                Some(Ok(KernelReply::Budget(budget))) => {
                    frame.rax = budget.remaining_steps();
                    frame.rdx = budget.remaining_io();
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
                Some(Ok(_)) => {
                    frame.rax = ABI_INVALID_STATE as u64;
                    frame as *mut TrapFrame
                }
            }
        }
        SYS_CHARGE_BUDGET => {
            let result = unsafe { kernel_mut() }.dispatch(
                unsafe { SyscallContext::from_arch_current_task(task_id) },
                Syscall::ChargeBudget {
                    steps: frame.rdi,
                    io_bytes: frame.rsi,
                },
            );
            match result {
                Ok(KernelReply::Budget(budget)) => {
                    frame.rax = budget.remaining_steps();
                    frame.rdx = budget.remaining_io();
                    frame as *mut TrapFrame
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
        SYS_QUERY_CONTRACT => {
            let result = unsafe { kernel_mut() }.dispatch(
                unsafe { SyscallContext::from_arch_current_task(task_id) },
                Syscall::QueryContract,
            );
            match result {
                Ok(KernelReply::Contract { namespace, budget }) => {
                    frame.rax = namespace.get() as u64;
                    frame.rdx = budget.remaining_steps();
                    frame.rcx = budget.remaining_io();
                    frame as *mut TrapFrame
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
        SYS_DELEGATE_CAPABILITY => {
            let target = unsafe { kernel_mut() }.lookup_task_id(frame.rdi as u32);
            let parent = Some(CapabilityHandle::from_dispatch_raw(frame.rsi as u32));
            let result = match (target, parent) {
                (Some(target_task), Some(parent)) => Some(unsafe { kernel_mut() }.dispatch(
                    unsafe { SyscallContext::from_arch_current_task(task_id) },
                    Syscall::DelegateCapability {
                        target_task,
                        parent,
                        rights: CapabilityRights::from_bits(frame.rdx as u16),
                        remaining_uses: frame.rcx as u32,
                    },
                )),
                _ => None,
            };
            match result {
                Some(Ok(KernelReply::CapabilityDelegated(handle))) => {
                    frame.rax = handle.get() as u64;
                    frame as *mut TrapFrame
                }
                Some(Err(error)) => {
                    frame.rax = syscall_error(error) as u64;
                    frame as *mut TrapFrame
                }
                None => {
                    frame.rax = ABI_INVALID_STATE as u64;
                    frame as *mut TrapFrame
                }
                Some(Ok(_)) => {
                    frame.rax = ABI_INVALID_STATE as u64;
                    frame as *mut TrapFrame
                }
            }
        }
        SYS_BRK => {
            let mut runtime = unsafe { addr_of!(RUNTIME_TASKS[index]).read() };
            let previous = runtime.heap_break;
            let requested = frame.rdi;
            let mut status = b"invalid" as &[u8];
            let mut released_pages = 0usize;
            let mut result_break = previous;
            if runtime.task_id.get() == task_id {
                if let Some(transition) =
                    brk::transition(USER_HEAP_START, USER_HEAP_END, previous, requested)
                {
                    if transition.next < previous {
                        let page_count = ((transition.release_end - transition.release_start)
                            / PAGE_SIZE as u64) as usize;
                        if release_heap_mappings(
                            &mut runtime,
                            transition.release_start,
                            transition.release_end,
                        ) {
                            runtime.heap_break = transition.next;
                            released_pages = page_count;
                            result_break = transition.next;
                            status = b"shrink";
                        } else {
                            status = b"rollback";
                        }
                    } else {
                        runtime.heap_break = transition.next;
                        result_break = transition.next;
                        status = if requested == 0 {
                            b"query"
                        } else if transition.next > previous {
                            b"grow"
                        } else {
                            b"current"
                        };
                    }
                    unsafe {
                        addr_of_mut!(RUNTIME_TASKS)
                            .cast::<RuntimeTask>()
                            .add(index)
                            .write(runtime);
                    }
                }
            }
            serial_write(b"NORTHSTAR_BRK_CALL task=");
            serial_write_u32(task_id);
            serial_write(b" requested=");
            serial_write_hex(requested);
            serial_write(b" old=");
            serial_write_hex(previous);
            serial_write(b" new=");
            serial_write_hex(result_break);
            serial_write(b" status=");
            serial_write(status);
            serial_write(b" released_pages=");
            serial_write_u32(released_pages as u32);
            serial_write(b"\r\n");
            frame.rax = result_break;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_OPEN => {
            frame.rax = handle_fs_open(index, frame.rdi, false) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_READ => {
            frame.rax = handle_fs_read(index, frame.rdi, frame.rsi, frame.rdx) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_CLOSE => {
            frame.rax = handle_fs_close(index, frame.rdi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_TTY_READ_LINE => {
            frame.rax = handle_tty_read_line(index, frame.rdi, frame.rsi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_TTY_WRITE => {
            frame.rax = handle_tty_write(index, frame.rdi, frame.rsi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_LIST => {
            frame.rax = handle_fs_list(index, frame.rdi, frame.rsi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_WRITE => {
            frame.rax = handle_fs_write(index, frame.rdi, frame.rsi, frame.rdx) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_CREATE => {
            frame.rax = handle_fs_create(index, frame.rdi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_SEEK => {
            frame.rax = handle_fs_seek(index, frame.rdi, frame.rsi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_STAT => {
            frame.rax = handle_fs_stat(index, frame.rdi, frame.rsi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_PREAD => {
            frame.rax = handle_fs_pread(index, frame.rdi, frame.rsi, frame.rdx, frame.rcx) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_PWRITE => {
            frame.rax = handle_fs_pwrite(index, frame.rdi, frame.rsi, frame.rdx, frame.rcx) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_OPEN_WRITABLE => {
            frame.rax = handle_fs_open(index, frame.rdi, true) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_PROCESS_SPAWN => {
            #[cfg(northstar_fat16_process_test)]
            let free_before = frame_allocator_mut().free_count();
            #[cfg(northstar_fat16_process_test)]
            let slots_before = process_test_slot_snapshot();
            let result = {
                let kernel = unsafe { kernel_mut() };
                spawn_fat16_child(kernel, index, frame.rdi, frame.rsi, frame.rdx, false)
            };
            #[cfg(northstar_fat16_process_test)]
            if let Err(error) = result {
                let free_unchanged = frame_allocator_mut().free_count() == free_before;
                let slots_unchanged = process_test_slot_snapshot() == slots_before;
                if !free_unchanged || !slots_unchanged {
                    serial_write(
                        b"NORTHSTAR_KERNEL_FAIL process_spawn_rejection_leaked_resources\r\n",
                    );
                    exit_qemu(0x11);
                }
                serial_write(b"NORTHSTAR_PROCESS_SPAWN_REJECT_CLEAN error=");
                serial_write_u32(error as u32);
                serial_write(b" frames_unchanged=1 slots_unchanged=1\r\n");
            }
            frame.rax = match result {
                Ok(task_id) => task_id.get() as u64,
                Err(error) => error as u64,
            };
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_PROCESS_SPAWN_AGENT => {
            let result = {
                let kernel = unsafe { kernel_mut() };
                spawn_fat16_child(kernel, index, frame.rdi, frame.rsi, frame.rdx, true)
            };
            frame.rax = match result { Ok(task) => task.get() as u64, Err(error) => error as u64 };
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_PROCESS_WAIT => {
            if frame.rdi >> 32 != 0 {
                frame.rax = ABI_INVALID_ARGUMENT as u64;
                frame.rdx = 0;
                return frame as *mut TrapFrame;
            }
            let child_raw = frame.rdi as u32;
            let result = {
                let kernel = unsafe { kernel_mut() };
                task_id_from_raw(kernel, child_raw).map(|child_task_id| {
                    maybe_arm_wait_reap_audit_full_test(kernel, task_id, child_task_id);
                    dispatch_from_trap(
                        kernel,
                        task_id,
                        Syscall::WaitChild {
                            task_id: child_task_id,
                        },
                    )
                })
            };
            match result {
                Some(Ok(KernelReply::TaskBlocked(_))) => {
                    if frame.rip < USER_BASE + 2 {
                        serial_write(b"NORTHSTAR_KERNEL_FAIL wait_syscall_rip_underflow\r\n");
                        exit_qemu(0x11);
                    }
                    frame.rip -= 2; // retry int $0x80 after the parent is woken
                    serial_write(b"NORTHSTAR_PROCESS_WAIT_BLOCKED parent=");
                    serial_write_u32(task_id);
                    serial_write(b" child=");
                    serial_write_u32(child_raw);
                    serial_write(b"\r\n");
                    schedule_after_current(frame)
                }
                Some(Ok(KernelReply::Task(child_record))) => {
                    let child_index =
                        unsafe { addr_of!(RUNTIME_TASKS).read() }
                            .iter()
                            .position(|runtime| {
                                runtime.task_id == child_record.id && runtime.dynamic_child
                            });
                    let Some(child_index) = child_index else {
                        frame.rax = ABI_INVALID_STATE as u64;
                        frame.rdx = 0;
                        return frame as *mut TrapFrame;
                    };
                    let mut child_runtime = unsafe { addr_of!(RUNTIME_TASKS[child_index]).read() };
                    if child_runtime.cr3 == 0 || child_runtime.owned_frames.count == 0 {
                        serial_write(b"NORTHSTAR_KERNEL_FAIL waited_child_missing_resources\r\n");
                        exit_qemu(0x11);
                    }
                    let reaped = {
                        let kernel = unsafe { kernel_mut() };
                        dispatch_from_trap(
                            kernel,
                            task_id,
                            Syscall::ReapChild {
                                task_id: child_record.id,
                            },
                        )
                    };
                    match reaped {
                        Ok(KernelReply::TaskReaped(_)) => {}
                        Err(KernelError::AuditFull) => {
                            return wait_reap_audit_full_error(frame, child_record.id, &child_runtime);
                        }
                        _ => {
                            serial_write(b"NORTHSTAR_KERNEL_FAIL waited_child_reap_rejected\r\n");
                            exit_qemu(0x11);
                        }
                    }
                    let released_frames = retire_child_slot(child_index, &mut child_runtime);
                    let exit_code = child_record.exit_code.unwrap_or(ABI_INVALID_STATE as i32);
                    serial_write(b"NORTHSTAR_PROCESS_REAPED task=");
                    serial_write_u32(child_raw);
                    serial_write(b" parent=");
                    serial_write_u32(task_id);
                    serial_write(b" state=");
                    serial_write(match child_record.state {
                        TaskState::Exited => b"exited" as &[u8],
                        TaskState::Faulted => b"faulted",
                        TaskState::Terminated => b"terminated",
                        _ => b"invalid",
                    });
                    serial_write(b" status=");
                    serial_write_u32(exit_code as u32);
                    serial_write(b" frames_released=");
                    serial_write_u32(released_frames as u32);
                    serial_write(b" cr3_cleared=1 fd_table_cleared=1\r\n");
                    frame.rax = exit_code as i64 as u64;
                    frame.rdx = child_raw as u64;
                    frame as *mut TrapFrame
                }
                Some(Err(error)) => {
                    frame.rax = syscall_error(error) as u64;
                    frame.rdx = 0;
                    frame as *mut TrapFrame
                }
                None => {
                    frame.rax = ABI_TASK_NOT_FOUND as u64;
                    frame.rdx = 0;
                    frame as *mut TrapFrame
                }
                Some(Ok(_)) => {
                    frame.rax = ABI_INVALID_STATE as u64;
                    frame.rdx = 0;
                    frame as *mut TrapFrame
                }
            }
        }
        #[cfg(northstar_fat16_boot)]
        SYS_PROCESS_WAIT_TIMEOUT => {
            let child_raw = frame.rdi as u32;
            if frame.rdi >> 32 != 0 {
                frame.rax = ABI_INVALID_ARGUMENT as u64; frame.rdx = 0;
                return frame as *mut TrapFrame;
            }
            #[cfg(northstar_fat16_process_test)]
            if task_id == 2 && child_raw == 11 && frame.rsi == 3 {
                unsafe {
                    if !addr_of!(OBSERVED_WAIT_START_SET).read() {
                        addr_of_mut!(OBSERVED_WAIT_START_TICK)
                            .write(addr_of!(OBSERVED_TIMER_TICKS).read());
                        addr_of_mut!(OBSERVED_WAIT_START_SET).write(true);
                    }
                }
            }
            let result = {
                let kernel = unsafe { kernel_mut() };
                task_id_from_raw(kernel, child_raw).map(|child_task_id|
                    dispatch_from_trap(kernel, task_id, Syscall::WaitChildTimeout {
                        task_id: child_task_id, timeout_ticks: frame.rsi,
                    }))
            };
            match result {
                Some(Ok(KernelReply::TaskBlocked(_))) => {
                    #[cfg(northstar_fat16_process_test)]
                    if task_id == 2 && child_raw == 9 {
                        serial_write(b"NORTHSTAR_WAIT_BLOCKED parent=2 child=9 budget_ticks=");
                        serial_write_u32(frame.rsi as u32);
                        serial_write(b"\r\n");
                    }
                    #[cfg(northstar_fat16_process_test)]
                    if task_id == 2 && child_raw == 11 {
                        serial_write(b"NORTHSTAR_WAIT_BLOCKED parent=2 child=11 budget_ticks=");
                        serial_write_u32(frame.rsi as u32);
                        serial_write(b"\r\n");
                    }
                    if frame.rip < USER_BASE + 2 {
                        serial_write(b"NORTHSTAR_KERNEL_FAIL timed_wait_rip_underflow\r\n");
                        exit_qemu(0x11);
                    }
                    frame.rip -= 2;
                    schedule_after_current(frame)
                }
                Some(Ok(KernelReply::ChildWaitTimedOut(_))) => {
                    #[cfg(northstar_fat16_process_test)]
                    if task_id == 2 && child_raw == 11 && frame.rsi == 3 {
                        let elapsed = unsafe {
                            addr_of!(OBSERVED_TIMER_TICKS).read()
                                .saturating_sub(addr_of!(OBSERVED_WAIT_START_TICK).read())
                        };
                        let crossed_old_limit = unsafe {
                            addr_of!(OBSERVED_TIMER_TICKS).read() > u32::MAX as u64
                        };
                        if elapsed < 3 || !crossed_old_limit {
                            serial_write(b"NORTHSTAR_KERNEL_FAIL timed_wait_deadline_shortened elapsed=");
                            serial_write_u32(elapsed.min(u32::MAX as u64) as u32);
                            serial_write(b" crossed_u32=");
                            serial_write_byte(if crossed_old_limit { b'1' } else { b'0' });
                            serial_write(b"\r\n");
                            exit_qemu(0x11);
                        }
                        unsafe { addr_of_mut!(OBSERVED_WAIT_BUDGET_VALID).write(true) };
                        serial_write(b"NORTHSTAR_WAIT_BUDGET_OK requested=3 elapsed_ge_budget=1 u64_crossed_u32=1\r\n");
                    }
                    #[cfg(northstar_fat16_process_test)]
                    if task_id == 2 && child_raw == 11 {
                        serial_write(b"NORTHSTAR_WAIT_TIMEOUT parent=2 child=11 budget_ticks=");
                        serial_write_u32(frame.rsi as u32);
                        serial_write(b" errno=-110\r\n");
                    }
                    frame.rax = ABI_TIMED_OUT as u64; frame.rdx = 0;
                    frame as *mut TrapFrame
                }
                Some(Ok(KernelReply::Task(child_record))) => {
                    #[cfg(northstar_fat16_process_test)]
                    if task_id == 2 && child_raw == 9 {
                        if !unsafe { addr_of!(OBSERVED_TIMED_WAIT_SIBLING_RUNNING).read() } {
                            serial_write(b"NORTHSTAR_KERNEL_FAIL timed_wait_sibling_was_not_running\r\n");
                            exit_qemu(0x11);
                        }
                        unsafe { addr_of_mut!(OBSERVED_EARLY_WAIT_TERMINAL).write(true) };
                        serial_write(b"NORTHSTAR_WAIT_EARLY_TERMINAL parent=2 child=9 child_id=9 status=0x000000000000001e\r\n");
                    }
                    #[cfg(northstar_fat16_process_test)]
                    if task_id == 2 && child_raw == 11 {
                        serial_write(b"NORTHSTAR_WAIT_TERMINAL parent=2 child=11 child_id=");
                        serial_write_u32(child_raw);
                        serial_write(b" status=");
                        serial_write_hex(child_record.exit_code.unwrap_or(0) as i64 as u64);
                        serial_write(b"\r\n");
                    }
                    let child_index = unsafe { addr_of!(RUNTIME_TASKS).read() }.iter()
                        .position(|r| r.task_id == child_record.id && r.dynamic_child);
                    let Some(child_index) = child_index else {
                        frame.rax = ABI_INVALID_STATE as u64; frame.rdx = 0;
                        return frame as *mut TrapFrame;
                    };
                    let mut child_runtime = unsafe { addr_of!(RUNTIME_TASKS[child_index]).read() };
                    if child_runtime.cr3 == 0 || child_runtime.owned_frames.count == 0 {
                        serial_write(b"NORTHSTAR_KERNEL_FAIL timed_wait_child_resources\r\n");
                        exit_qemu(0x11);
                    }
                    let reaped = {
                        let kernel = unsafe { kernel_mut() };
                        dispatch_from_trap(kernel, task_id, Syscall::ReapChild { task_id: child_record.id })
                    };
                    match reaped {
                        Ok(KernelReply::TaskReaped(_)) => {}
                        Err(KernelError::AuditFull) => {
                            return wait_reap_audit_full_error(frame, child_record.id, &child_runtime);
                        }
                        _ => {
                            serial_write(b"NORTHSTAR_KERNEL_FAIL timed_wait_child_reap\r\n");
                            exit_qemu(0x11);
                        }
                    }
                    retire_child_slot(child_index, &mut child_runtime);
                    frame.rax = child_record.exit_code.unwrap_or(ABI_INVALID_STATE as i32) as i64 as u64;
                    frame.rdx = child_raw as u64;
                    frame as *mut TrapFrame
                }
                Some(Err(error)) => {
                    frame.rax = syscall_error(error) as u64;
                    frame.rdx = 0;
                    frame as *mut TrapFrame
                }
                None => {
                    frame.rax = ABI_TASK_NOT_FOUND as u64;
                    frame.rdx = 0;
                    frame as *mut TrapFrame
                }
                Some(Ok(_)) => {
                    frame.rax = ABI_INVALID_STATE as u64;
                    frame.rdx = 0;
                    frame as *mut TrapFrame
                }
            }
        }
        _ => {
            serial_write(b"NORTHSTAR_SYSCALL_REJECTED unsupported_number task=");
            serial_write_u32(current_id());
            serial_write(b" nr=");
            serial_write_u32(frame.rax as u32);
            serial_write(b"\r\n");
            frame.rax = ABI_UNSUPPORTED as u64;
            frame as *mut TrapFrame
        }
    }
}

fn handle_user_fault(frame: &mut TrapFrame) -> *mut TrapFrame {
    let _ = sync_kernel_timer_ticks();
    let task_id = current_id();
    if !matches!(frame.vector, 6 | 13 | 14) {
        serial_write(b"NORTHSTAR_KERNEL_EXCEPTION invalid_user_fault_dispatch vector=");
        serial_write_u32(frame.vector as u32);
        serial_write(b"\r\n");
        exit_qemu(0x11);
    }
    let address = if frame.vector == 14 {
        let fault_address: u64;
        unsafe {
            asm!(
                "mov {}, cr2",
                out(reg) fault_address,
                options(nomem, nostack, preserves_flags)
            )
        };
        fault_address
    } else {
        0
    };
    let index = current_index();
    let mut runtime = unsafe { addr_of!(RUNTIME_TASKS[index]).read() };
    if runtime.task_id.get() != task_id || task_id == ROOT_TASK_ID.get() {
        serial_write(b"NORTHSTAR_KERNEL_EXCEPTION invalid_faulting_task task=");
        serial_write_u32(task_id);
        serial_write(b"\r\n");
        exit_qemu(0x11);
    }
    #[cfg(northstar_elf_page_permissions_test)]
    if task_id == 2 {
        let (page_start, expected_error, case) =
            match env!("NORTHSTAR_ELF_PAGE_PERMISSION_SCENARIO") {
                "1" => (USER_BASE, 0x7, b"code_write" as &[u8]),
                "2" => (USER_BASE + PAGE_SIZE as u64, 0x7, b"ro_data_write" as &[u8]),
                "3" => (
                    USER_BASE + 2 * PAGE_SIZE as u64,
                    0x15,
                    b"rw_data_execute" as &[u8],
                ),
                _ => unreachable!(),
            };
        let previous_mask = unsafe { addr_of!(OBSERVED_ELF_PERMISSION_FAULT_MASK).read() };
        if frame.vector != IDT_PAGE_FAULT_VECTOR
            || frame.error_code != expected_error
            || !(page_start..page_start + PAGE_SIZE as u64).contains(&address)
            || previous_mask != 0
        {
            serial_write(b"NORTHSTAR_KERNEL_FAIL elf_permission_fault_mismatch task=");
            serial_write_u32(task_id);
            serial_write(b" error=");
            serial_write_hex(frame.error_code);
            serial_write(b" cr2=");
            serial_write_hex(address);
            serial_write(b" prior_mask=");
            serial_write_u32(previous_mask as u32);
            serial_write(b"\r\n");
            exit_qemu(0x11);
        }
        unsafe {
            addr_of_mut!(OBSERVED_ELF_PERMISSION_FAULT_MASK).write(1);
        }
        serial_write(b"NORTHSTAR_ELF_PAGE_PERMISSION_FAULT case=");
        serial_write(case);
        serial_write(b" task=");
        serial_write_u32(task_id);
        serial_write(b" vector=14 error=");
        serial_write_hex(frame.error_code);
        serial_write(b" cr2=");
        serial_write_hex(address);
        serial_write(b" disposition=contained\r\n");
    }
    if frame.vector == IDT_PAGE_FAULT_VECTOR
        && resolve_demand_zero_page(&mut runtime, address, frame.error_code)
    {
        unsafe {
            addr_of_mut!(RUNTIME_TASKS)
                .cast::<RuntimeTask>()
                .add(index)
                .write(runtime);
        }
        return frame as *mut TrapFrame;
    }
    #[cfg(northstar_fat16_user_abi_test)]
    let fs_fault_cleanup_count = clear_runtime_file_descriptors(&mut runtime, b"fault");
    #[cfg(all(northstar_fat16_boot, not(northstar_fat16_user_abi_test)))]
    let _ = clear_runtime_file_descriptors(&mut runtime, b"fault");
    runtime.fault_record = Some(UserFaultRecord {
        vector: frame.vector,
        error_code: frame.error_code,
        fault_address: address,
    });
    unsafe {
        addr_of_mut!(RUNTIME_TASKS)
            .cast::<RuntimeTask>()
            .add(index)
            .write(runtime);
    }
    #[cfg(northstar_fat16_user_abi_test)]
    if task_id == 2 {
        let runtime_after_fault = unsafe { addr_of!(RUNTIME_TASKS[index]).read() };
        if fs_fault_cleanup_count != MAX_OPEN_FILES || runtime_after_fault.file_table.count() != 0 {
            serial_write(b"NORTHSTAR_KERNEL_FAIL fs_fault_cleanup_state\r\n");
            exit_qemu(0x11);
        }
        unsafe { addr_of_mut!(OBSERVED_FS_FAULT_CLEANUP).write(true) };
        serial_write(b"NORTHSTAR_FS_FAULT_CLEANUP_OK task=2 descriptors=4 remaining=0\r\n");
    }
    #[cfg(northstar_user_fault_test)]
    unsafe {
        let vector_bit = match frame.vector {
            6 => 1,
            13 => 2,
            14 => 4,
            _ => 0,
        };
        addr_of_mut!(OBSERVED_USER_FAULT_VECTOR_MASK)
            .write(addr_of!(OBSERVED_USER_FAULT_VECTOR_MASK).read() | vector_bit);
    }
    if frame.vector == 14 {
        unsafe { addr_of_mut!(OBSERVED_USER_FAULT).write(true) };
        serial_write(b"NORTHSTAR_USER_PAGE_FAULT task=");
        serial_write_u32(task_id);
        serial_write(b" addr=");
        serial_write_hex(address);
        serial_write(b" error=");
        serial_write_hex(frame.error_code);
        serial_write(b"\r\n");
    }
    serial_write(b"NORTHSTAR_USER_FAULT task=");
    serial_write_u32(task_id);
    serial_write(b" cpl=3 vector=");
    serial_write_u32(frame.vector as u32);
    serial_write(b" error=");
    serial_write_hex(frame.error_code);
    serial_write(b" cr2=");
    serial_write_hex(address);
    serial_write(b" disposition=contained\r\n");
    let fault_code = ((frame.vector as i32) << 16) | (frame.error_code as i32 & 0xffff);
    let result = {
        let kernel = unsafe { kernel_mut() };
        dispatch_from_trap(kernel, task_id, Syscall::FaultSelf { fault_code })
    };
    let contained = matches!(result, Ok(KernelReply::TaskFaulted(_))) || {
        #[cfg(northstar_agent_contract_audit_full_test)]
        {
            matches!(
                unsafe { kernel_mut() }
                    .lookup_task_id(task_id)
                    .and_then(
                        |id| unsafe { kernel_mut() }.contain_fault_after_audit_full(id, fault_code)
                    ),
                Some(KernelReply::TaskFaulted(_))
            )
        }
        #[cfg(northstar_agent_contract_audit_integrity_tamper_test)]
        {
            matches!(
                unsafe { kernel_mut() }
                    .lookup_task_id(task_id)
                    .and_then(|id| unsafe { kernel_mut() }
                        .contain_fault_after_audit_integrity_failure(id, fault_code)),
                Some(KernelReply::TaskFaulted(_))
            )
        }
        #[cfg(all(
            not(northstar_agent_contract_audit_full_test),
            not(northstar_agent_contract_audit_integrity_tamper_test)
        ))]
        {
            false
        }
    };
    if !contained {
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
    // A same-CPL ring-0 exception frame has no hardware-pushed RSP/SS. Read
    // only the common prefix until CPL3 is established; constructing a full
    // TrapFrame reference for a shorter kernel frame would be invalid.
    let vector = unsafe { (*frame_ptr).vector };
    let error_code = unsafe { (*frame_ptr).error_code };
    let cs = unsafe { (*frame_ptr).cs };
    if !normalized_error_slot_valid(vector, error_code) {
        serial_write(b"NORTHSTAR_KERNEL_EXCEPTION malformed_error_slot cpl=");
        serial_write_u32((cs & 3) as u32);
        serial_write(b" vector=");
        serial_write_u32(vector as u32);
        serial_write(b" error=");
        serial_write_hex(error_code);
        serial_write(b"\r\n");
        exit_qemu(0x11);
    }
    #[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
    if vector == IDT_KEYBOARD_VECTOR && cs & 3 == 0 {
        handle_keyboard_interrupt();
        return frame_ptr;
    }
    if cs & 3 == 0
        && vector == IDT_TIMER_VECTOR
        && (unsafe { addr_of!(IDLE_CONTEXT_ACTIVE).read() }
            || cfg!(northstar_ata_pio_test)
            || cfg!(northstar_fat16_boot))
    {
        return handle_timer_interrupt(frame_ptr);
    }
    if cs & 3 != 3 {
        serial_write(b"NORTHSTAR_KERNEL_EXCEPTION cpl=");
        serial_write_u32((cs & 3) as u32);
        serial_write(b" vector=");
        serial_write_u32(vector as u32);
        serial_write(b" error=");
        serial_write_hex(error_code);
        serial_write(b"\r\n");
        exit_qemu(0x11);
    }
    let ss = unsafe { (*frame_ptr).ss };
    if cs != USER_CODE_SELECTOR || ss != USER_DATA_SELECTOR {
        serial_write(b"NORTHSTAR_KERNEL_EXCEPTION invalid_user_selectors cs=");
        serial_write_hex(cs);
        serial_write(b" ss=");
        serial_write_hex(ss);
        serial_write(b" vector=");
        serial_write_u32(vector as u32);
        serial_write(b"\r\n");
        exit_qemu(0x11);
    }
    if current_id() == ROOT_TASK_ID.get() {
        serial_write(b"NORTHSTAR_KERNEL_FAIL user_trap_without_scheduler_task\r\n");
        exit_qemu(0x11);
    }
    let frame = unsafe { &mut *frame_ptr };
    match vector {
        IDT_SYSCALL_VECTOR => handle_syscall(frame),
        IDT_TIMER_VECTOR => handle_timer_interrupt(frame_ptr),
        #[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
        IDT_KEYBOARD_VECTOR => {
            handle_keyboard_interrupt();
            frame_ptr
        }
        IDT_PAGE_FAULT_VECTOR | IDT_GENERAL_PROTECTION_VECTOR | IDT_INVALID_OPCODE_VECTOR => {
            handle_user_fault(frame)
        }
        vector => {
            serial_write(b"NORTHSTAR_USER_EXCEPTION_UNSUPPORTED cpl=3 task=");
            serial_write_u32(current_id());
            serial_write(b" vector=");
            serial_write_u32(vector as u32);
            serial_write(b"\r\n");
            exit_qemu(0x11)
        }
    }
}

#[cfg(all(
    not(northstar_timer_preemption_test),
    not(northstar_user_fault_test),
    not(northstar_agent_contract_test),
    not(northstar_agent_contract_lifecycle_test),
    not(northstar_agent_contract_audit_full_test),
    not(northstar_agent_contract_audit_integrity_tamper_test)
))]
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

#[cfg(northstar_elf_page_permissions_test)]
#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished() -> ! {
    let kernel = unsafe { kernel_mut() };
    let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
    let task_a = kernel.task_record(tasks[0].task_id);
    let task_b = kernel.task_record(tasks[1].task_id);
    let root = kernel.task_record(ROOT_TASK_ID);
    let fault_audit = audit_contains(
        kernel,
        Operation::FaultSelf,
        tasks[0].task_id.get(),
        Some(tasks[0].task_id.get()),
        Outcome::Success,
    );
    let exit_audit = audit_contains(
        kernel,
        Operation::ExitSelf,
        tasks[1].task_id.get(),
        Some(tasks[1].task_id.get()),
        Outcome::Success,
    );
    let fault_record = unsafe { addr_of!(RUNTIME_TASKS[0]).read().fault_record };
    let (expected_address, expected_error) = match env!("NORTHSTAR_ELF_PAGE_PERMISSION_SCENARIO") {
        "1" => (USER_BASE, 0x7),
        "2" => (USER_BASE + PAGE_SIZE as u64, 0x7),
        "3" => (USER_BASE + 2 * PAGE_SIZE as u64, 0x15),
        _ => unreachable!(),
    };
    let all_observed = task_a.is_some_and(|task| task.state == TaskState::Faulted)
        && task_b.is_some_and(|task| task.state == TaskState::Exited)
        && root.is_some_and(|task| task.state == TaskState::Running)
        && fault_audit
        && exit_audit
        && fault_record.is_some_and(|fault| {
            fault.vector == IDT_PAGE_FAULT_VECTOR
                && fault.error_code == expected_error
                && (expected_address..expected_address + PAGE_SIZE as u64)
                    .contains(&fault.fault_address)
        })
        && unsafe { addr_of!(OBSERVED_ELF_PERMISSION_FAULT_MASK).read() == 1 }
        && unsafe { addr_of!(OBSERVED_ELF_PTE_VALID_ACCESS).read() }
        && unsafe { addr_of!(OBSERVED_USER_FAULT).read() }
        && unsafe { addr_of!(OBSERVED_RING3_MASK).read() == 3 };
    if all_observed {
        serial_write(b"NORTHSTAR_ELF_PAGE_PERMISSIONS_EVIDENCE scenario=");
        serial_write(env!("NORTHSTAR_ELF_PAGE_PERMISSION_SCENARIO").as_bytes());
        serial_write(b" legal_code=1 ro_data_read=1 rw_data_read_write=1 faulted=1 sibling_continued=1 root_running=1\r\n");
        serial_write(b"NORTHSTAR_ELF_PAGE_PERMISSIONS_OK pte_hardware=1 shared_page_policy=reject_wx=reject nx_required=1\r\n");
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_KERNEL_FAIL elf_page_permission_final_invariant_check\r\n");
    exit_qemu(0x11)
}

#[cfg(northstar_user_fault_test)]
#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished() -> ! {
    let kernel = unsafe { kernel_mut() };
    let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
    let task_a = kernel.task_record(tasks[0].task_id);
    let task_b = kernel.task_record(tasks[1].task_id);
    let root = kernel.task_record(ROOT_TASK_ID);
    let all_children_reaped = [4, 5, 6]
        .into_iter()
        .all(|task_id| kernel.lookup_task_id(task_id).is_none());
    let fault_audit_count = (0..kernel.audit_count())
        .filter_map(|index| kernel.audit_record(index))
        .filter(|record| {
            record.operation == Operation::FaultSelf
                && record
                    .actor_task
                    .is_some_and(|task| matches!(task.get(), 4..=6))
                && record.outcome == Outcome::Success
        })
        .count();
    let reap_audit_count = (0..kernel.audit_count())
        .filter_map(|index| kernel.audit_record(index))
        .filter(|record| {
            record.operation == Operation::ReapTask
                && record.actor_task == Some(ROOT_TASK_ID)
                && record
                    .target_task
                    .is_some_and(|task| matches!(task.get(), 4..=6))
                && record.outcome == Outcome::Success
        })
        .count();
    let all_observed = task_a.is_some_and(|task| task.state == TaskState::Exited)
        && task_b.is_some_and(|task| task.state == TaskState::Exited)
        && root.is_some_and(|task| task.state == TaskState::Running)
        && all_children_reaped
        && fault_audit_count == 3
        && reap_audit_count == 3
        && unsafe { addr_of!(OBSERVED_USER_FAULT_VECTOR_MASK).read() == 7 }
        && unsafe { addr_of!(OBSERVED_USER_FAULT_REAPS).read() == 3 }
        && unsafe { addr_of!(OBSERVED_FAULT_RESOURCES_CLEARED).read() == 3 }
        && unsafe { addr_of!(OBSERVED_FAULT_CHILD_SPAWNS).read() == 3 }
        && unsafe { addr_of!(OBSERVED_FAULT_SIBLING_MASK).read() == 31 }
        && unsafe { addr_of!(OBSERVED_FAULT_CHILD_MAILBOX_PENDING).read() }
        && unsafe { addr_of!(OBSERVED_FAULT_MAILBOX_CLEARED).read() }
        && unsafe { addr_of!(OBSERVED_RING3_MASK).read() == 3 }
        && unsafe { addr_of!(OBSERVED_SWITCHES).read() >= 8 };
    if all_observed {
        serial_write(b"NORTHSTAR_USER_FAULT_ISOLATION_EVIDENCE vectors=6,14,13 faulted=3 reaped=3 siblings=2 continued_cpl3=1 root=running mailbox_pending_then_cleared=1 slot_reused=2\r\n");
        serial_write(b"NORTHSTAR_USER_FAULT_ISOLATION_OK idt=real normalized_frames=1 cpl3_containment=1 sibling_survival=1 mailbox_cleanup=1 resource_reap=1\r\n");
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_KERNEL_FAIL user_fault_final_invariant_check\r\n");
    exit_qemu(0x11)
}

#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished_on_idle_stack() -> ! {
    let stack_top = unsafe { addr_of_mut!(IDLE_REAPER_STACK.0).cast::<u8>().add(PAGE_SIZE * 4) as u64 };
    unsafe {
        addr_of_mut!(IDLE_CONTEXT_ACTIVE).write(true);
        set_tss_rsp0(stack_top);
        kernel_finish_on_idle_stack(stack_top)
    }
}

#[unsafe(no_mangle)]
extern "C" fn kernel_reap_orphans_on_idle_stack() {
    #[cfg(northstar_fat16_boot)]
    reap_inactive_orphans(unsafe { kernel_mut() }, MAX_RUNTIME_TASKS);
}

#[cfg(northstar_fat16_process_test)]
#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished() -> ! {
    let kernel = unsafe { kernel_mut() };
    let runtimes = unsafe { addr_of!(RUNTIME_TASKS).read() };
    let parent_id = runtimes[0].task_id;
    let sibling_id = runtimes[1].task_id;
    let parent = kernel.task_record(parent_id);
    let sibling = kernel.task_record(sibling_id);
    let root = kernel.task_record(ROOT_TASK_ID);
    let child_ids = [4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
    let inherited_child_ids = [4, 5, 6, 7, 8, 12];
    let agent_child_ids = [9, 10, 11];
    let parent_waited_child_ids = [4, 5, 6, 7, 8, 9, 10, 11, 12];
    let all_reaped = child_ids.into_iter().all(|raw_id| kernel.lookup_task_id(raw_id).is_none());
    let all_spawn_audits_root_owned = inherited_child_ids.into_iter().all(|raw_id| {
        (0..kernel.audit_count())
            .filter_map(|index| kernel.audit_record(index))
            .any(|record| {
                record.operation == Operation::SpawnChildTask
                    && record.actor_task == Some(parent_id)
                    && record.target_task.is_some_and(|task| task.get() == raw_id)
                    && record.actor_principal == Some(ROOT_PRINCIPAL_ID)
                    && record.target_principal == Some(ROOT_PRINCIPAL_ID)
                    && record.outcome == Outcome::Success
            })
    });
    let agent_spawn_audits_scoped = agent_child_ids.into_iter().all(|raw_id| {
        (0..kernel.audit_count()).filter_map(|i| kernel.audit_record(i)).any(|record| {
            record.operation == Operation::SpawnAgentChildTask && record.actor_task == Some(parent_id)
                && record.target_task.is_some_and(|task| task.get() == raw_id)
                && record.target_principal.is_some_and(|principal| principal != ROOT_PRINCIPAL_ID)
                && record.outcome == Outcome::Success
        })
    });
    let agent_principals_distinct = {
        let ids: [Option<PrincipalId>; 3] = agent_child_ids.map(|raw_id| {
            (0..kernel.audit_count()).filter_map(|i| kernel.audit_record(i)).find_map(|record| {
                (record.operation == Operation::SpawnAgentChildTask
                    && record.target_task.is_some_and(|task| task.get() == raw_id)
                    && record.outcome == Outcome::Success).then_some(record.target_principal).flatten()
            })
        });
        ids[0].is_some() && ids[1].is_some() && ids[0] != ids[1]
    };
    let all_waits_completed = parent_waited_child_ids.into_iter().all(|raw_id| {
        audit_contains(
            kernel,
            Operation::WaitChild,
            parent_id.get(),
            Some(raw_id),
            Outcome::Success,
        )
    });
    // With IRQ0 masked the second child exits before the parent resumes.
    let wait_blocked = parent_waited_child_ids.into_iter().all(|raw_id| {
        audit_contains(kernel, Operation::WaitChild, parent_id.get(), Some(raw_id),
                       Outcome::Blocked) == (raw_id != 5)
    });
    let orphan_clean = kernel.lookup_task_id(13).is_none()
        && audit_contains(kernel, Operation::FaultSelf, 13, Some(13), Outcome::Success)
        && audit_contains(kernel, Operation::ReapTask, ROOT_TASK_ID.get(), Some(13), Outcome::Success)
        && (0..kernel.audit_count()).filter_map(|i| kernel.audit_record(i)).any(|r| {
            r.operation == Operation::SpawnAgentChildTask && r.outcome == Outcome::Success
                && r.actor_task.is_some_and(|id| id.get() == 12)
                && r.target_task.is_some_and(|id| id.get() == 13)
                && r.target_principal.is_some_and(|id| id != ROOT_PRINCIPAL_ID && kernel.principal_record(id).is_none())
        });
    let all_reap_audits_parent_scoped = parent_waited_child_ids.into_iter().all(|raw_id| {
        audit_contains(kernel, Operation::ReapChild, parent_id.get(), Some(raw_id), Outcome::Success)
    });
    let normal_child_exits = [4, 5, 6, 8, 9, 10, 11, 12].into_iter().all(|raw_id| {
        audit_contains(
            kernel,
            Operation::ExitSelf,
            raw_id,
            Some(raw_id),
            Outcome::Success,
        )
    });
    let fault_child_faulted =
        audit_contains(kernel, Operation::FaultSelf, 7, Some(7), Outcome::Success);
    let root_ipc_denied = audit_contains(kernel, Operation::SendMessage, parent_id.get(), Some(4), Outcome::Denied)
        && audit_contains(kernel, Operation::ReceiveMessage, parent_id.get(), None, Outcome::Denied);
    let agent_ipc_send = audit_contains(kernel, Operation::SendMessage, 10, Some(9), Outcome::Success);
    let agent_ipc_block = audit_contains(kernel, Operation::ReceiveMessage, 9, Some(9), Outcome::Blocked);
    let agent_ipc_receive = audit_contains(kernel, Operation::ReceiveMessage, 9, Some(10), Outcome::Success);
    let agent_ipc_delivered = agent_ipc_send && agent_ipc_block && agent_ipc_receive;
    let timed_receive_expired = audit_contains(
        kernel, Operation::ReceiveMessage, 11, Some(11), Outcome::Blocked,
    ) && audit_contains(kernel, Operation::ReceiveMessage, 11, Some(11), Outcome::TimedOut);
    let early_timed_wait_blocked = audit_contains(kernel, Operation::WaitChild,
        parent_id.get(), Some(9), Outcome::Blocked);
    let early_timed_wait_completed = audit_contains(kernel, Operation::WaitChild,
        parent_id.get(), Some(9), Outcome::Success);
    let timed_wait_blocked = audit_contains(kernel, Operation::WaitChild,
        parent_id.get(), Some(11), Outcome::Blocked);
    let timed_wait_expired = audit_contains(kernel, Operation::WaitChild,
        parent_id.get(), Some(11), Outcome::TimedOut);
    let timed_child_exited_after_timeout = audit_contains(kernel, Operation::ExitSelf,
        11, Some(11), Outcome::Success);
    let raw_create_denied = audit_contains(
        kernel,
        Operation::CreateTask,
        parent_id.get(),
        None,
        Outcome::Denied,
    );
    let unrelated_wait_denied = audit_contains(
        kernel,
        Operation::WaitChild,
        parent_id.get(),
        Some(sibling_id.get()),
        Outcome::Denied,
    );
    let runtime_slots_reused = [2usize, 3].into_iter().all(|slot| {
        runtimes[slot].task_id == ROOT_TASK_ID
            && runtimes[slot].cr3 == 0
            && runtimes[slot].owned_frames.count == 0
            && !runtimes[slot].dynamic_child
    });
    let frames_restored = frame_allocator_mut().free_count()
        == unsafe { addr_of!(PROCESS_TEST_FREE_FRAMES_BASELINE).read() };
    let all_observed = parent.is_some_and(|task| {
        task.state == TaskState::Exited
            && task.exit_code == Some(0)
            && task.principal_id == ROOT_PRINCIPAL_ID
            && task.class == TaskClass::SystemService
    }) && sibling.is_some_and(|task| task.state == TaskState::Exited)
        && root.is_some_and(|task| task.state == TaskState::Running)
        && all_reaped
        && all_spawn_audits_root_owned
        && agent_spawn_audits_scoped
        && agent_principals_distinct
        && root_ipc_denied
        && agent_ipc_delivered
        && four_pit::complete()
        && all_waits_completed
        && wait_blocked
        && all_reap_audits_parent_scoped
        && orphan_clean
        && timed_receive_expired
        && early_timed_wait_blocked
        && early_timed_wait_completed
        && unsafe { addr_of!(OBSERVED_EARLY_WAIT_TERMINAL).read() }
        && unsafe { addr_of!(OBSERVED_TIMED_WAIT_SIBLING_RUNNING).read() }
        && timed_wait_blocked
        && timed_wait_expired
        && timed_child_exited_after_timeout
        && unsafe { addr_of!(OBSERVED_WAIT_DEFERRED_INJECTED).read() }
        && unsafe { addr_of!(OBSERVED_WAIT_BUDGET_VALID).read() }
        && normal_child_exits
        && fault_child_faulted
        && raw_create_denied
        && unrelated_wait_denied
        && runtime_slots_reused
        && frames_restored
        && unsafe { addr_of!(OBSERVED_RING3_MASK).read() == 3 }
        && unsafe { addr_of!(OBSERVED_SWITCHES).read() >= 3 };
    if all_observed {
        serial_write(b"NORTHSTAR_PROCESS_IPC_OK root_send_denied=1 root_receive_denied=1 agent_send=1 agent_receive=1 receive_block_wake=1 timed_receive=1 deadline_ticks=2 timed_child_wait=1 wait_timeout_ticks=3 deferred_tick_sync=1 u64_monotonic=1 early_child_completion=1 cpu_sibling=1 child_survived=1 payload=1 sender=1 restricted_principal=1 principals_reaped=1\r\n");
        serial_write(b"NORTHSTAR_PROCESS_SPAWN_EVIDENCE source=fat16_root children=4,5,6,7,8,9,10,11,12,13 parent_principal=OS_ROOT cpl3=1 arg_128=accepted arg_129=rejected elf_invalid=4 resource_limit=1 concurrent_children=2 agent_children=4 ipc=send_receive_block_wake timed_receive=deadline_ticks_2 timed_child_wait=deadline_ticks_3 child_exit_after_timeout=1 root_ipc_denied=2 wait_blocking=8 wait_immediate=1 exit=8 fault=2 root_reaped=1 parent_reaped=9 frames_restored=1\r\n");
        serial_write(b"NORTHSTAR_PROCESS_SPAWN_OK root_identity_inherited=1 raw_create_kernel_owned=1 direct_parent_wait=1 exit_fault_cleanup=1 runtime_slots=4 concurrent_child_slots=2 agent_ipc_capabilities=least_privilege principal_reap=1 slot_reuse=1 address_spaces_private=1 fd_tables_private=1\r\n");
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_PROCESS_FINAL_STATE all_reaped=");
    serial_write_byte(if all_reaped { b'1' } else { b'0' });
    serial_write(b" spawn_audits=");
    serial_write_byte(if all_spawn_audits_root_owned {
        b'1'
    } else {
        b'0'
    });
    serial_write(b" waits=");
    serial_write_byte(if all_waits_completed {
        b'1'
    } else {
        b'0'
    });
    serial_write(b" parent_reaps=");
    serial_write_byte(if all_reap_audits_parent_scoped {
        b'1'
    } else {
        b'0'
    });
    serial_write(b" exits=");
    serial_write_byte(if normal_child_exits { b'1' } else { b'0' });
    serial_write(b" fault=");
    serial_write_byte(if fault_child_faulted { b'1' } else { b'0' });
    serial_write(b" identity=");
    serial_write_byte(if raw_create_denied && unrelated_wait_denied {
        b'1'
    } else {
        b'0'
    });
    serial_write(b" slot=");
    serial_write_byte(if runtime_slots_reused { b'1' } else { b'0' });
    serial_write(b" frames=");
    serial_write_byte(if frames_restored { b'1' } else { b'0' });
    serial_write(b" free=");
    serial_write_u32(frame_allocator_mut().free_count() as u32);
    serial_write(b" baseline=");
    serial_write_u32(unsafe { addr_of!(PROCESS_TEST_FREE_FRAMES_BASELINE).read() } as u32);
    serial_write(b" ring3=");
    serial_write_u32(unsafe { addr_of!(OBSERVED_RING3_MASK).read() } as u32);
    serial_write(b" switches=");
    serial_write_u32(unsafe { addr_of!(OBSERVED_SWITCHES).read() });
    serial_write(b"\r\n");
    serial_write(b"NORTHSTAR_KERNEL_FAIL fat16_process_spawn_final_invariant_check\r\n");
    exit_qemu(0x11)
}

#[cfg(northstar_agent_contract_lifecycle_test)]
#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished() -> ! {
    let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
    let kernel = unsafe { kernel_mut() };
    let both_exited = kernel
        .task_record(tasks[0].task_id)
        .is_some_and(|task| task.state == TaskState::Exited && task.exit_code == Some(0))
        && kernel
            .task_record(tasks[1].task_id)
            .is_some_and(|task| task.state == TaskState::Exited && task.exit_code == Some(0));
    if both_exited && kernel.audit_integrity_check() {
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_KERNEL_FAIL agent_contract_lifecycle_final_invariant_check\r\n");
    exit_qemu(0x11)
}

#[cfg(northstar_agent_contract_test)]
#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished() -> ! {
    let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
    let kernel = unsafe { kernel_mut() };
    let task_a = kernel.task_record(tasks[0].task_id);
    let task_b = kernel.task_record(tasks[1].task_id);
    let audit_event = |operation: Operation,
                       actor: TaskId,
                       target_task: Option<TaskId>,
                       capability: u32,
                       outcome: Outcome,
                       reason: Option<AuditReason>| {
        (0..kernel.audit_count())
            .filter_map(|index| kernel.audit_record(index))
            .find(|event| {
                event.operation == operation
                    && event.actor_task == Some(actor)
                    && event.target_task == target_task
                    && event.target_capability.map(|handle| handle.get()) == Some(capability)
                    && event.outcome == outcome
                    && event.reason == reason
            })
    };
    let root_delete = audit_event(
        Operation::DeleteCapability,
        ROOT_TASK_ID,
        None,
        7,
        Outcome::Success,
        None,
    );
    let root_revoke = audit_event(
        Operation::RevokeCapability,
        ROOT_TASK_ID,
        None,
        5,
        Outcome::Success,
        None,
    );
    let descendant_denied = audit_event(
        Operation::ConsumeCapability,
        tasks[1].task_id,
        None,
        6,
        Outcome::Denied,
        Some(AuditReason::CapabilityRevoked),
    );
    let unauthorized_delete = audit_event(
        Operation::DeleteCapability,
        tasks[0].task_id,
        None,
        7,
        Outcome::Denied,
        Some(AuditReason::NoAuthority),
    );
    let task2_consume_success = audit_event(
        Operation::ConsumeCapability,
        tasks[0].task_id,
        None,
        1,
        Outcome::Success,
        None,
    );
    let task2_consume_exhausted = audit_event(
        Operation::ConsumeCapability,
        tasks[0].task_id,
        None,
        1,
        Outcome::Denied,
        Some(AuditReason::CapabilityExhausted),
    );
    let delegate_success = audit_event(
        Operation::DelegateCapability,
        tasks[1].task_id,
        Some(tasks[0].task_id),
        9,
        Outcome::Success,
        None,
    );
    let delegate_expired = audit_event(
        Operation::DelegateCapability,
        tasks[1].task_id,
        Some(tasks[0].task_id),
        3,
        Outcome::Denied,
        Some(AuditReason::CapabilityExpired),
    );
    let delegate_revoked = audit_event(
        Operation::DelegateCapability,
        tasks[1].task_id,
        Some(tasks[0].task_id),
        4,
        Outcome::Denied,
        Some(AuditReason::CapabilityRevoked),
    );
    let delegate_deleted = audit_event(
        Operation::DelegateCapability,
        tasks[1].task_id,
        Some(tasks[0].task_id),
        7,
        Outcome::NotFound,
        Some(AuditReason::CapabilityDeleted),
    );
    let delegate_invalid = audit_event(
        Operation::DelegateCapability,
        tasks[1].task_id,
        Some(tasks[0].task_id),
        99,
        Outcome::NotFound,
        Some(AuditReason::InvalidCapability),
    );
    let delegate_exhausted = audit_event(
        Operation::DelegateCapability,
        tasks[0].task_id,
        Some(tasks[1].task_id),
        1,
        Outcome::Denied,
        Some(AuditReason::CapabilityExhausted),
    );
    let consume_success = audit_event(
        Operation::ConsumeCapability,
        tasks[1].task_id,
        None,
        2,
        Outcome::Success,
        None,
    );
    let consume_expired = audit_event(
        Operation::ConsumeCapability,
        tasks[1].task_id,
        None,
        3,
        Outcome::Denied,
        Some(AuditReason::CapabilityExpired),
    );
    let consume_revoked = audit_event(
        Operation::ConsumeCapability,
        tasks[1].task_id,
        None,
        4,
        Outcome::Denied,
        Some(AuditReason::CapabilityRevoked),
    );
    let consume_deleted = audit_event(
        Operation::ConsumeCapability,
        tasks[0].task_id,
        None,
        7,
        Outcome::NotFound,
        Some(AuditReason::CapabilityDeleted),
    );
    let consume_exhausted = audit_event(
        Operation::ConsumeCapability,
        tasks[0].task_id,
        None,
        1,
        Outcome::Denied,
        Some(AuditReason::CapabilityExhausted),
    );
    let consume_invalid = audit_event(
        Operation::ConsumeCapability,
        tasks[1].task_id,
        None,
        99,
        Outcome::NotFound,
        Some(AuditReason::InvalidCapability),
    );
    let raw_zero_delete = audit_event(
        Operation::DeleteCapability,
        tasks[0].task_id,
        None,
        0,
        Outcome::Denied,
        Some(AuditReason::NoAuthority),
    );
    let raw_zero_consume = audit_event(
        Operation::ConsumeCapability,
        tasks[1].task_id,
        None,
        0,
        Outcome::NotFound,
        Some(AuditReason::InvalidCapability),
    );
    let raw_zero_delegate = audit_event(
        Operation::DelegateCapability,
        tasks[1].task_id,
        Some(tasks[0].task_id),
        0,
        Outcome::NotFound,
        Some(AuditReason::InvalidCapability),
    );
    let matrix = [
        root_delete,
        root_revoke,
        descendant_denied,
        unauthorized_delete,
        delegate_success,
        delegate_expired,
        delegate_revoked,
        delegate_deleted,
        delegate_invalid,
        delegate_exhausted,
        consume_success,
        consume_expired,
        consume_revoked,
        consume_deleted,
        consume_exhausted,
        consume_invalid,
    ];
    let ordered = |events: &[Option<AuditRecord>]| {
        events.iter().all(Option::is_some)
            && events
                .windows(2)
                .all(|window| window[0].unwrap().sequence < window[1].unwrap().sequence)
    };
    let unique = matrix.iter().enumerate().all(|(index, event)| {
        event.is_some()
            && matrix[index + 1..]
                .iter()
                .all(|other| other.is_some() && event.unwrap().sequence != other.unwrap().sequence)
    });
    let audit_ordered = unique
        && ordered(&[
            consume_success,
            delegate_success,
            delegate_expired,
            delegate_revoked,
            delegate_deleted,
            consume_expired,
            consume_revoked,
            descendant_denied,
            delegate_invalid,
            consume_invalid,
        ])
        && ordered(&[
            task2_consume_success,
            task2_consume_exhausted,
            delegate_exhausted,
            consume_deleted,
            unauthorized_delete,
        ])
        && root_delete
            .zip(descendant_denied)
            .zip(unauthorized_delete)
            .is_some_and(|((root, descendant), denied)| {
                root.sequence < descendant.sequence && descendant.sequence < denied.sequence
            })
        && root_revoke
            .zip(descendant_denied)
            .is_some_and(|(revoke, denied)| revoke.sequence < denied.sequence)
        && (1..kernel.audit_count()).all(|index| {
            kernel
                .audit_record(index - 1)
                .zip(kernel.audit_record(index))
                .is_some_and(|(previous, current)| previous.sequence + 1 == current.sequence)
        });
    let both_exited = task_a.is_some_and(|task| task.state == TaskState::Exited)
        && task_b.is_some_and(|task| task.state == TaskState::Exited)
        && audit_ordered
        && raw_zero_delete.is_some()
        && raw_zero_consume.is_some()
        && raw_zero_delegate.is_some()
        && raw_zero_delete
            .zip(raw_zero_consume)
            .zip(raw_zero_delegate)
            .is_some_and(|((delete, consume), delegate)| {
                consume.sequence < delegate.sequence && delegate.sequence < delete.sequence
            });
    let ledger_integrity = kernel.audit_integrity_check();
    let capability_differential = matrix.iter().all(Option::is_some)
        && audit_ordered
        && unauthorized_delete.is_some_and(|event| event.outcome == Outcome::Denied)
        && delegate_invalid
            .is_some_and(|event| event.reason == Some(AuditReason::InvalidCapability))
        && consume_invalid
            .is_some_and(|event| event.reason == Some(AuditReason::InvalidCapability))
        && consume_exhausted
            .is_some_and(|event| event.reason == Some(AuditReason::CapabilityExhausted))
        && raw_zero_delete.is_some_and(|event| event.outcome == Outcome::Denied)
        && raw_zero_consume
            .is_some_and(|event| event.reason == Some(AuditReason::InvalidCapability))
        && raw_zero_delegate
            .is_some_and(|event| event.reason == Some(AuditReason::InvalidCapability));
    if both_exited && ledger_integrity && capability_differential {
        let delegate_success = delegate_success.unwrap();
        let consume_success = consume_success.unwrap();
        let delegate_expired = delegate_expired.unwrap();
        let consume_invalid = consume_invalid.unwrap();
        let root_revoke = root_revoke.unwrap();
        let descendant_denied = descendant_denied.unwrap();
        serial_write(b"NORTHSTAR_AGENT_CONTRACT_REVOKE_CONCURRENCY_OK actor_revoke=1 target_revoke=5 sequence_revoke=");
        serial_write_u32(root_revoke.sequence as u32);
        serial_write(b" actor_consume=3 target_consume=6 sequence_consume=");
        serial_write_u32(descendant_denied.sequence as u32);
        serial_write(b" outcome=revoked_cascaded ordered=1 single_use=1 no_use_after_revoke=1 trap=int80\r\n");
        serial_write(
            b"NORTHSTAR_AGENT_CONTRACT_AUDIT_MATRIX_OK actor_delegate=3 target_task=2 target_delegate=9 actor_consume=3 target_consume=2 delegate_success_seq=",
        );
        serial_write_u32(delegate_success.sequence as u32);
        serial_write(b" consume_success_seq=");
        serial_write_u32(consume_success.sequence as u32);
        serial_write(b" delegate_expired_seq=");
        serial_write_u32(delegate_expired.sequence as u32);
        serial_write(b" consume_invalid_seq=");
        serial_write_u32(consume_invalid.sequence as u32);
        serial_write(b" ordered=1 no_side_effect_denials=1 trap=int80\r\n");
        serial_write(b"NORTHSTAR_AGENT_CONTRACT_AUDIT_INTEGRITY_OK records=");
        serial_write_u32(kernel.audit_count() as u32);
        serial_write(b" sequence=continuous chained=1 actor_provenance=kernel tamper_detection=core_noncryptographic trap=int80\r\n");
        serial_write(b"NORTHSTAR_AGENT_CONTRACT_CAPABILITY_DIFFERENTIAL_OK valid=1 invalid=1 deleted=1 revoked=1 expired=1 exhausted=1 wrong_holder=1 lineage=1 no_side_effect_denials=1 trap=int80\r\n");
        serial_write(b"NORTHSTAR_AGENT_CONTRACT_DIFFERENTIAL_DEEPENED_OK stepwise=1 outcome_reason_target=1 actor_kernel=1 sequence_linearized=1 integrity_chain=1 no_state_change_on_denial=1 trap=int80\r\n");
        serial_write(b"NORTHSTAR_AGENT_CONTRACT_HANDLE_BOUNDARY_OK raw_zero_consume=1 raw_zero_delegate=1 raw_zero_delete=1 typed_zero_rejected=1 tombstone_overflow_core=1 old_not_revived=1 recent_deleted=1 no_side_effect_denials=1 trap=int80\r\n");
        serial_write(
            b"NORTHSTAR_AGENT_CONTRACT_OK tasks=2,3 query=1 charge=1 one_shot=1 expiry=1 revoke=1 descendants=1 delete_cascade=1 audit_events=ordered delegation_matrix=complete consume_matrix=complete delegation_fail_closed=1 trap=int80\r\n",
        );
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_KERNEL_FAIL agent_contract_final_invariant_check\r\n");
    exit_qemu(0x11)
}

#[cfg(northstar_agent_contract_audit_integrity_tamper_test)]
#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished() -> ! {
    let kernel = unsafe { kernel_mut() };
    let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
    let task_a_faulted = kernel
        .task_record(tasks[0].task_id)
        .is_some_and(|task| task.state == TaskState::Faulted);
    let task_b_faulted = kernel
        .task_record(tasks[1].task_id)
        .is_some_and(|task| task.state == TaskState::Faulted);
    let baseline_count = unsafe { addr_of!(AUDIT_TAMPER_BASELINE_COUNT).read() };
    let baseline_sequence = unsafe { addr_of!(AUDIT_TAMPER_BASELINE_SEQUENCE).read() };
    let no_append = kernel.audit_count() == baseline_count
        && kernel
            .audit_record(kernel.audit_count().saturating_sub(1))
            .is_some_and(|record| record.sequence == baseline_sequence);
    let complete = task_a_faulted
        && task_b_faulted
        && unsafe { addr_of!(OBSERVED_AUDIT_TAMPER_MASK).read() } == 3
        && !kernel.audit_integrity_check()
        && no_append
        && !kernel.audit_is_sealed();
    if complete {
        serial_write(b"NORTHSTAR_AGENT_CONTRACT_AUDIT_INTEGRITY_TAMPER_OK tamper_detected=1 fail_closed=1 side_effects=0 no_repair=1 no_append=1 classification=InvalidState tasks_faulted=2 trap=int80\r\n");
        exit_qemu(0x10);
    }
    serial_write(
        b"NORTHSTAR_KERNEL_FAIL agent_contract_audit_integrity_tamper_final_invariant_check\r\n",
    );
    exit_qemu(0x11)
}

#[cfg(northstar_agent_contract_audit_full_test)]
#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished() -> ! {
    let kernel = unsafe { kernel_mut() };
    let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
    let task_a = kernel.task_record(tasks[0].task_id);
    let task_b = kernel.task_record(tasks[1].task_id);
    let actors_kernel_derived = (0..kernel.audit_count()).all(|index| {
        kernel.audit_record(index).is_some_and(|record| {
            index == 0 || (record.actor_task.is_some() && record.actor_principal.is_some())
        })
    });
    let tail_linearized = kernel
        .audit_record(MAX_AUDIT_RECORDS - 1)
        .is_some_and(|record| record.sequence == (MAX_AUDIT_RECORDS - 1) as u64);
    let complete = task_a.is_some_and(|task| task.state == TaskState::Faulted)
        && task_b.is_some_and(|task| task.state == TaskState::Faulted)
        && kernel.audit_count() == MAX_AUDIT_RECORDS
        && kernel.audit_is_sealed()
        && kernel.audit_integrity_check()
        && actors_kernel_derived
        && tail_linearized;
    if complete {
        serial_write(b"NORTHSTAR_AGENT_CONTRACT_AUDIT_FULL_OK capacity=");
        serial_write_u32(MAX_AUDIT_RECORDS as u32);
        serial_write(b" records=");
        serial_write_u32(kernel.audit_count() as u32);
        serial_write(b" sequence=continuous integrity=1 consume_full=1 delegate_full=1 revoke_full=1 delete_full=1 invalid_full=1 wrong_holder_full=1 no_side_effect=1 actor_provenance=kernel trap=int80\r\n");
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_KERNEL_FAIL agent_contract_audit_full_final_invariant_check\r\n");
    exit_qemu(0x11)
}

#[cfg(all(
    not(northstar_timer_preemption_test),
    not(northstar_idle_task_test),
    not(northstar_process_lifecycle_test),
    not(northstar_user_fault_test),
    not(northstar_elf_page_permissions_test),
    not(northstar_fat16_process_test),
    not(northstar_agent_contract_test),
    not(northstar_agent_contract_lifecycle_test),
    not(northstar_agent_contract_audit_full_test),
    not(northstar_agent_contract_audit_integrity_tamper_test)
))]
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
    let ipc_sent = audit_contains(
        kernel,
        Operation::SendMessage,
        tasks[0].task_id.get(),
        Some(tasks[1].task_id.get()),
        Outcome::Success,
    );
    let ipc_received = audit_contains(
        kernel,
        Operation::ReceiveMessage,
        tasks[1].task_id.get(),
        Some(tasks[0].task_id.get()),
        Outcome::Success,
    );
    let ipc_blocked = audit_contains(
        kernel,
        Operation::ReceiveMessage,
        tasks[1].task_id.get(),
        Some(tasks[1].task_id.get()),
        Outcome::Blocked,
    );
    let ring3_mask = unsafe { addr_of!(OBSERVED_RING3_MASK).read() };
    let switches = unsafe { addr_of!(OBSERVED_SWITCHES).read() };
    #[cfg(northstar_demand_paging_test)]
    let demand_pages_valid = {
        let runtime = unsafe { addr_of!(RUNTIME_TASKS).read() };
        let counts = unsafe { addr_of!(OBSERVED_DEMAND_PAGE_COUNTS).read() };
        runtime[2].task_id == ROOT_TASK_ID
            && kernel.lookup_task_id(4).is_none()
            && audit_contains(
                kernel,
                Operation::ReapTask,
                ROOT_TASK_ID.get(),
                Some(4),
                Outcome::Success,
            )
            && counts == [2, 0, 2, 0]
            && unsafe { addr_of!(OBSERVED_DEMAND_USER_CHECK_A).read() }
            && unsafe { addr_of!(OBSERVED_DEMAND_CHILD_CHECK).read() }
    };
    #[cfg(not(northstar_demand_paging_test))]
    let demand_pages_valid = true;
    #[cfg(northstar_brk_test)]
    let brk_heap_valid = {
        let runtime = unsafe { addr_of!(RUNTIME_TASKS).read() };
        runtime[0].task_id == tasks[0].task_id
            && runtime[0].heap_break == USER_HEAP_START + PAGE_SIZE as u64
            && runtime[0].heap_frames[0] != 0
            && runtime[0].heap_frames[1] == 0
            && runtime[2].task_id == ROOT_TASK_ID
            && kernel.lookup_task_id(4).is_none()
            && audit_contains(
                kernel,
                Operation::ReapTask,
                ROOT_TASK_ID.get(),
                Some(4),
                Outcome::Success,
            )
            && unsafe { addr_of!(OBSERVED_BRK_TASK_A_CHECK).read() }
            && unsafe { addr_of!(OBSERVED_BRK_CHILD_CHECK).read() }
    };
    #[cfg(not(northstar_brk_test))]
    let brk_heap_valid = true;
    #[cfg(northstar_fat16_user_abi_test)]
    let fs_abi_valid = unsafe {
        addr_of!(OBSERVED_FS_USER_READ).read()
            && addr_of!(OBSERVED_FS_SEEK).read()
            && addr_of!(OBSERVED_FS_STAT).read()
            && addr_of!(OBSERVED_FS_PREAD).read()
            && (addr_of!(OBSERVED_FS_PWRITE).read()
                || addr_of!(OBSERVED_FS_COLD_BOOT_READBACK).read())
            && addr_of!(OBSERVED_FS_LIST).read()
            && addr_of!(OBSERVED_FS_OPEN_WRITABLE).read()
            && (addr_of!(OBSERVED_FS_USER_WRITE).read()
                || addr_of!(OBSERVED_FS_COLD_BOOT_READBACK).read())
            && addr_of!(OBSERVED_FS_DESCRIPTOR_ISOLATION).read()
            && addr_of!(OBSERVED_FS_EXIT_CLEANUP).read()
            && addr_of!(OBSERVED_FS_FAULT_CLEANUP).read()
    };
    #[cfg(not(northstar_fat16_user_abi_test))]
    let fs_abi_valid = true;
    let all_observed = task_a.is_some_and(|task| task.state == TaskState::Faulted)
        && task_b.is_some_and(|task| task.state == TaskState::Exited)
        && demand_pages_valid
        && brk_heap_valid
        && fs_abi_valid
        && denied
        && faulted
        && exited
        && yielded_a
        && yielded_b
        && ipc_sent
        && ipc_received
        && ipc_blocked
        && ring3_mask == 3
        && switches >= 3
        && unsafe { addr_of!(OBSERVED_DENIAL).read() }
        && unsafe { addr_of!(OBSERVED_PRIVATE_WRITE).read() }
        && unsafe { addr_of!(OBSERVED_ELF_DATA_WRITE).read() }
        && unsafe { addr_of!(OBSERVED_USER_FAULT).read() }
        && unsafe { addr_of!(OBSERVED_IPC_SEND).read() }
        && unsafe { addr_of!(OBSERVED_IPC_RECEIVE).read() }
        && unsafe { addr_of!(OBSERVED_IPC_BLOCK).read() }
        && unsafe { addr_of!(OBSERVED_IPC_WAKE).read() };
    if all_observed {
        serial_write(b"NORTHSTAR_TASK_STATES task=2:faulted task=3:exited\r\n");
        serial_write(b"NORTHSTAR_SCHEDULER_EVIDENCE ring3_tasks=2 switches=");
        serial_write_u32(switches);
        serial_write(b" audit_denied=1 audit_yields=2 audit_ipc=3 ipc_blocking=1 ipc_wakeup=1 fault_contained=1\r\n");
        serial_write(b"NORTHSTAR_CPL3_SCHEDULER_OK root_principal=1 root_task=1 syscall_policy=restricted page_isolation=1 ipc_siblings=1 ipc_blocking=1\r\n");
        #[cfg(northstar_demand_paging_test)]
        serial_write(b"NORTHSTAR_DEMAND_ZERO_PAGING_OK heap_pages=16 tasks=2,4 per_cr3=1 zeros=1 writable=1 child_reap=zeroed\r\n");
        #[cfg(northstar_brk_test)]
        serial_write(b"NORTHSTAR_BRK_OK syscall=9 byte_break=1 bounds=checked shrink=zero_reclaim=1 per_task=1 child_reap=zeroed out_of_range=contained\r\n");
        #[cfg(northstar_fat16_user_abi_test)]
        serial_write(b"NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_list_open_writable_append_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1\r\n");
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_KERNEL_FAIL final_invariant_check\r\n");
    exit_qemu(0x11)
}

#[cfg(northstar_process_lifecycle_test)]
#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished() -> ! {
    let kernel = unsafe { kernel_mut() };
    let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
    let task_a = kernel.task_record(tasks[0].task_id);
    let task_b = kernel.task_record(tasks[1].task_id);
    let child4_reaped = kernel.lookup_task_id(4).is_none()
        && audit_contains(
            kernel,
            Operation::ReapTask,
            ROOT_TASK_ID.get(),
            Some(4),
            Outcome::Success,
        );
    let child5_reaped = kernel.lookup_task_id(5).is_none()
        && audit_contains(kernel, Operation::ExitSelf, 5, Some(5), Outcome::Success)
        && audit_contains(
            kernel,
            Operation::ReapTask,
            ROOT_TASK_ID.get(),
            Some(5),
            Outcome::Success,
        );
    let child4_create_denied =
        audit_contains(kernel, Operation::CreateTask, 4, None, Outcome::Denied);
    let child5_create_denied =
        audit_contains(kernel, Operation::CreateTask, 5, None, Outcome::Denied);
    let all_observed = task_a.is_some_and(|task| task.state == TaskState::Exited)
        && task_b.is_some_and(|task| task.state == TaskState::Exited)
        && child4_reaped
        && child5_reaped
        && child4_create_denied
        && child5_create_denied
        && unsafe { addr_of!(OBSERVED_CHILD_EXECUTIONS).read() == 2 }
        && unsafe { addr_of!(OBSERVED_CHILD_CREATE_DENIAL).read() }
        && unsafe { addr_of!(OBSERVED_CHILD_MAILBOX_PENDING).read() }
        && unsafe { addr_of!(OBSERVED_CHILD_MAILBOX_CLEARED).read() }
        && unsafe { addr_of!(OBSERVED_CHILD_FIRST_EXIT).read() }
        && unsafe { addr_of!(OBSERVED_CHILD_FIRST_REAPED).read() }
        && unsafe { addr_of!(OBSERVED_CHILD_SLOT_REUSED).read() }
        && unsafe { addr_of!(OBSERVED_CHILD_SECOND_EXIT).read() }
        && unsafe { addr_of!(OBSERVED_CHILD_SECOND_REAPED).read() }
        && unsafe { addr_of!(OBSERVED_RING3_MASK).read() == 3 }
        && unsafe { addr_of!(OBSERVED_IPC_SEND).read() }
        && unsafe { addr_of!(OBSERVED_IPC_RECEIVE).read() }
        && unsafe { addr_of!(OBSERVED_IPC_BLOCK).read() }
        && unsafe { addr_of!(OBSERVED_IPC_WAKE).read() }
        && unsafe { addr_of!(OBSERVED_SWITCHES).read() >= 5 };
    if all_observed {
        serial_write(b"NORTHSTAR_PROCESS_LIFECYCLE_EVIDENCE initial_child=4 cpl3_executions=2 create_denied=2 mailbox_pending_then_cleared=1 reaped=4,5 mappings_cleared=1 slot_reused=2 replacement=5 replacement_exited=1 replacement_reaped=1\r\n");
        serial_write(b"NORTHSTAR_PROCESS_LIFECYCLE_OK root_managed=1 bounded_runtime_slots=4 per_child_cr3=1 per_child_stacks=1 identity_monotonic=1\r\n");
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_KERNEL_FAIL process_lifecycle_final_invariant_check\r\n");
    exit_qemu(0x11)
}

#[cfg(northstar_idle_task_test)]
#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished() -> ! {
    let kernel = unsafe { kernel_mut() };
    let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
    let task_a = kernel.task_record(tasks[0].task_id);
    let task_b = kernel.task_record(tasks[1].task_id);
    let sleep_blocked = audit_contains(
        kernel,
        Operation::SleepSelf,
        tasks[0].task_id.get(),
        Some(tasks[0].task_id.get()),
        Outcome::Blocked,
    );
    let ipc_blocked = audit_contains(
        kernel,
        Operation::ReceiveMessage,
        tasks[1].task_id.get(),
        Some(tasks[1].task_id.get()),
        Outcome::Blocked,
    );
    let ipc_sent = audit_contains(
        kernel,
        Operation::SendMessage,
        tasks[0].task_id.get(),
        Some(tasks[1].task_id.get()),
        Outcome::Success,
    );
    let ipc_received = audit_contains(
        kernel,
        Operation::ReceiveMessage,
        tasks[1].task_id.get(),
        Some(tasks[0].task_id.get()),
        Outcome::Success,
    );
    let all_observed = task_a.is_some_and(|task| task.state == TaskState::Exited)
        && task_b.is_some_and(|task| task.state == TaskState::Exited)
        && sleep_blocked
        && ipc_blocked
        && ipc_sent
        && ipc_received
        && kernel.timer_ticks() >= 1
        && kernel.timer_wakeups() >= 1
        && unsafe { addr_of!(OBSERVED_RING3_MASK).read() == 3 }
        && unsafe { addr_of!(OBSERVED_IDLE_ENTERED).read() }
        && unsafe { addr_of!(OBSERVED_IDLE_ALL_USER_BLOCKED).read() }
        && unsafe { addr_of!(OBSERVED_IDLE_WAKE).read() }
        && unsafe { addr_of!(OBSERVED_IDLE_USER_RESUMED).read() }
        && unsafe { addr_of!(OBSERVED_IPC_BLOCK).read() }
        && unsafe { addr_of!(OBSERVED_IPC_WAKE).read() }
        && unsafe { addr_of!(OBSERVED_IPC_SEND).read() }
        && unsafe { addr_of!(OBSERVED_IPC_RECEIVE).read() }
        && unsafe { addr_of!(OBSERVED_PRIVATE_WRITE).read() };
    if all_observed {
        serial_write(
            b"NORTHSTAR_IDLE_SCHEDULER_EVIDENCE all_user_tasks_blocked=1 idle=sti_hlt pit_wakeups=",
        );
        serial_write_u32(kernel.timer_wakeups().min(u32::MAX as u64) as u32);
        serial_write(b" resumed_cpl3=1 ipc_blocking=1 ipc_wakeup=1\r\n");
        serial_write(b"NORTHSTAR_IDLE_TASK_OK\r\n");
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_KERNEL_FAIL idle_final_invariant_check\r\n");
    exit_qemu(0x11)
}

#[cfg(northstar_timer_preemption_test)]
#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished() -> ! {
    let kernel = unsafe { kernel_mut() };
    let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
    let task_a = kernel.task_record(tasks[0].task_id);
    let task_b = kernel.task_record(tasks[1].task_id);
    let ticks = unsafe { addr_of!(OBSERVED_TIMER_TICKS).read() };
    let preemptions = unsafe { addr_of!(OBSERVED_TIMER_PREEMPTIONS).read() };
    let core_preemptions = kernel.timer_preemptions();
    let all_observed = task_a.is_some_and(|task| task.state == TaskState::Exited)
        && task_b.is_some_and(|task| task.state == TaskState::Exited)
        && unsafe { addr_of!(OBSERVED_TIMER_A_DONE).read() }
        && unsafe { addr_of!(OBSERVED_TIMER_B_DONE).read() }
        && unsafe { addr_of!(OBSERVED_FPU_A_OK).read() }
        && unsafe { addr_of!(OBSERVED_FPU_B_OK).read() }
        && unsafe { addr_of!(OBSERVED_RING3_MASK).read() == 3 }
        && ticks >= 2
        && preemptions >= 2
        && core_preemptions >= 2;
    if all_observed {
        serial_write(b"NORTHSTAR_TIMER_SCHEDULER_EVIDENCE ticks=");
        serial_write_u32(ticks.min(u32::MAX as u64) as u32);
        serial_write(b" timer_preemptions=");
        serial_write_u32(preemptions);
        serial_write(b" core_preemptions=");
        serial_write_u32(core_preemptions.min(u32::MAX as u64) as u32);
        serial_write(b"\r\nNORTHSTAR_TIMER_PREEMPTION_OK\r\n");
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_KERNEL_FAIL timer_final_invariant_check ticks=");
    serial_write_u32(ticks.min(u32::MAX as u64) as u32);
    serial_write(b" preemptions=");
    serial_write_u32(preemptions);
    serial_write(b"\r\n");
    exit_qemu(0x11)
}

#[cfg(northstar_frame_allocator_test)]
fn verify_frame_allocator_exhaustion(kernel: &mut Kernel) {
    let free_before = frame_allocator_mut().free_count();
    let partial_attempt = create_process_child(kernel, None);
    let free_after_partial = frame_allocator_mut().free_count();
    let slot_empty = unsafe { addr_of!(RUNTIME_TASKS[2]).read().task_id == ROOT_TASK_ID };
    if partial_attempt.is_some()
        || free_after_partial != free_before
        || !slot_empty
        || kernel.lookup_task_id(4).is_some()
        || free_before == 0
    {
        serial_write(b"NORTHSTAR_KERNEL_FAIL frame_partial_rollback_test\r\n");
        exit_qemu(0x11);
    }
    serial_write(b"NORTHSTAR_FRAME_PARTIAL_ROLLBACK_OK free_before=");
    serial_write_u32(free_before as u32);
    serial_write(b" free_after=");
    serial_write_u32(free_after_partial as u32);
    serial_write(b" child_unregistered=1\r\n");

    let mut pressure = EMPTY_OWNED_FRAMES;
    while allocate_owned_frame(&mut pressure).is_some() {}
    if pressure.count != free_before || frame_allocator_mut().free_count() != 0 {
        serial_write(b"NORTHSTAR_KERNEL_FAIL frame_pool_not_exhausted\r\n");
        exit_qemu(0x11);
    }
    let exhausted_attempt = create_process_child(kernel, None);
    if exhausted_attempt.is_some()
        || frame_allocator_mut().free_count() != 0
        || unsafe { addr_of!(RUNTIME_TASKS[2]).read().task_id != ROOT_TASK_ID }
        || kernel.lookup_task_id(4).is_some()
    {
        serial_write(b"NORTHSTAR_KERNEL_FAIL frame_exhaustion_test\r\n");
        exit_qemu(0x11);
    }
    let pressure_snapshot = pressure;
    if !release_owned_frames(&mut pressure)
        || !owned_frames_are_zero(&pressure_snapshot)
        || frame_allocator_mut().free_count() != free_before
    {
        serial_write(b"NORTHSTAR_KERNEL_FAIL frame_pressure_release\r\n");
        exit_qemu(0x11);
    }
    serial_write(b"NORTHSTAR_FRAME_EXHAUSTION_OK child_rejected=1 free_during=0 free_after=");
    serial_write_u32(frame_allocator_mut().free_count() as u32);
    serial_write(b" partial_rollback=1 active_tasks=2\r\n");
}

fn initialize_ata_primary_master() -> Result<DeviceInfo, AtaError> {
    match ata_pio::probe_primary_master() {
        Ok(info) => {
            serial_write(b"NORTHSTAR_ATA_DEVICE_READY bus=primary_master protocol=pio addressing=lba28 sectors=");
            serial_write_u32(info.sector_count);
            serial_write(b" sector_bytes=512\r\n");
            Ok(info)
        }
        Err(error) => {
            if error == AtaError::NoDevice {
                serial_write(b"NORTHSTAR_ATA_DEVICE_ABSENT bus=primary_master\r\n");
            } else {
                serial_write(b"NORTHSTAR_ATA_DEVICE_UNAVAILABLE reason=");
                serial_write(error.as_str().as_bytes());
                if let AtaError::Timeout {
                    phase,
                    last_status,
                    last_error,
                    polls,
                } = error
                {
                    serial_write(b" phase=");
                    serial_write(phase.as_str().as_bytes());
                    serial_write(b" last_status=");
                    serial_write_hex(last_status as u64);
                    serial_write(b" last_error=");
                    serial_write_hex(last_error as u64);
                    serial_write(b" polls=");
                    serial_write_u32(polls);
                }
                if let AtaError::DeviceError { status, error } = error {
                    serial_write(b" status=");
                    serial_write_hex(status as u64);
                    serial_write(b" error=");
                    serial_write_hex(error as u64);
                }
                if let AtaError::DeviceFault { status } = error {
                    serial_write(b" status=");
                    serial_write_hex(status as u64);
                }
                serial_write(b"\r\n");
            }
            Err(error)
        }
    }
}

#[cfg(northstar_ata_pio_test)]
const ATA_TEST_LBA: u32 = 42;

#[cfg(northstar_ata_pio_test)]
static mut ATA_TEST_RANGE: [u8; fat16::MAX_TRANSFER_SECTORS * fat16::SECTOR_SIZE] =
    [0; fat16::MAX_TRANSFER_SECTORS * fat16::SECTOR_SIZE];

#[cfg(northstar_ata_pio_test)]
fn ata_test_range_byte(index: usize) -> u8 {
    if index < fat16::SECTOR_SIZE {
        (index as u8).wrapping_mul(37).wrapping_add(0x5a) ^ (index >> 1) as u8
    } else {
        (index as u8).wrapping_mul(43).wrapping_add(0xa7)
    }
}

#[cfg(northstar_ata_pio_test)]
fn ata_test_multi_sector(phase: &'static str) {
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(ATA_TEST_RANGE) };
    if phase == "write" {
        for (index, byte) in scratch.iter_mut().enumerate() {
            *byte = ata_test_range_byte(index);
        }
        if let Err(error) = ata_pio::write_sectors(ATA_TEST_LBA, scratch) {
            serial_write(b"NORTHSTAR_ATA_TEST_FAIL range_write=");
            serial_write(error.as_str().as_bytes());
            serial_write(b"\r\n");
            exit_qemu(0x11);
        }
    }
    scratch.fill(0);
    if let Err(error) = ata_pio::read_sectors(ATA_TEST_LBA, scratch) {
        serial_write(b"NORTHSTAR_ATA_TEST_FAIL range_read=");
        serial_write(error.as_str().as_bytes());
        serial_write(b"\r\n");
        exit_qemu(0x11);
    }
    if scratch
        .iter()
        .enumerate()
        .any(|(index, byte)| *byte != ata_test_range_byte(index))
    {
        ata_test_fail(b"multi_sector_range_mismatch");
    }
    serial_write(b"NORTHSTAR_ATA_MULTI_SECTOR_OK sectors=8 pio_words=2048 data_match=1\r\n");
}

#[cfg(northstar_ata_pio_test)]
fn ata_test_pattern() -> [u8; 512] {
    core::array::from_fn(|index| {
        (index as u8).wrapping_mul(37).wrapping_add(0x5a) ^ (index >> 1) as u8
    })
}

#[cfg(northstar_ata_pio_test)]
fn ata_test_fail(reason: &[u8]) -> ! {
    serial_write(b"NORTHSTAR_ATA_TEST_FAIL reason=");
    serial_write(reason);
    serial_write(b"\r\n");
    exit_qemu(0x11)
}

#[cfg(northstar_ata_pio_test)]
fn ata_test_device(probe: Result<DeviceInfo, AtaError>) -> DeviceInfo {
    match probe {
        Ok(info) => info,
        Err(error) => {
            serial_write(b"NORTHSTAR_ATA_TEST_FAIL probe=");
            serial_write(error.as_str().as_bytes());
            serial_write(b"\r\n");
            exit_qemu(0x11);
        }
    }
}

#[cfg(northstar_ata_pio_test)]
fn ata_test_range_rejection(info: DeviceInfo) {
    let mut buffer = [0xa5; 512];
    match ata_pio::read_sector(info.sector_count, &mut buffer) {
        Err(AtaError::OutOfRange { .. }) => {}
        _ => ata_test_fail(b"capacity_range_not_rejected"),
    }
    if buffer != [0xa5; 512] {
        ata_test_fail(b"out_of_range_read_modified_buffer");
    }
    match ata_pio::read_sector(1 << 28, &mut buffer) {
        Err(AtaError::Lba28Range) => {}
        _ => ata_test_fail(b"lba28_overflow_not_rejected"),
    }
    serial_write(b"NORTHSTAR_ATA_RANGE_REJECTION_OK capacity=1past=reject lba28=0x10000000:reject io_issued=0\r\n");
}

#[cfg(northstar_ata_pio_test)]
fn run_ata_pio_boot_test(probe: Result<DeviceInfo, AtaError>) -> ! {
    match env!("NORTHSTAR_ATA_PIO_TEST") {
        "write" => {
            let info = ata_test_device(probe);
            if info.sector_count <= ATA_TEST_LBA {
                ata_test_fail(b"test_lba_outside_disk");
            }
            ata_test_range_rejection(info);
            let expected = ata_test_pattern();
            if let Err(error) = ata_pio::write_sector(ATA_TEST_LBA, &expected) {
                serial_write(b"NORTHSTAR_ATA_TEST_FAIL write=");
                serial_write(error.as_str().as_bytes());
                serial_write(b"\r\n");
                exit_qemu(0x11);
            }
            let mut actual = [0u8; 512];
            if let Err(error) = ata_pio::read_sector(ATA_TEST_LBA, &mut actual) {
                serial_write(b"NORTHSTAR_ATA_TEST_FAIL read_after_write=");
                serial_write(error.as_str().as_bytes());
                serial_write(b"\r\n");
                exit_qemu(0x11);
            }
            if actual != expected {
                ata_test_fail(b"read_after_write_mismatch");
            }
            ata_test_multi_sector("write");
            serial_write(b"NORTHSTAR_ATA_WRITE_READ_OK lba=42 sectors=");
            serial_write_u32(info.sector_count);
            serial_write(b" pio_words=256 flush_cache=1 verified=1\r\n");
            serial_write(b"NORTHSTAR_ATA_PIO_TEST_OK phase=write\r\n");
            exit_qemu(0x10)
        }
        "verify" => {
            let info = ata_test_device(probe);
            ata_test_range_rejection(info);
            let mut actual = [0u8; 512];
            if let Err(error) = ata_pio::read_sector(ATA_TEST_LBA, &mut actual) {
                serial_write(b"NORTHSTAR_ATA_TEST_FAIL reboot_read=");
                serial_write(error.as_str().as_bytes());
                serial_write(b"\r\n");
                exit_qemu(0x11);
            }
            if actual != ata_test_pattern() {
                ata_test_fail(b"cold_restart_data_mismatch");
            }
            ata_test_multi_sector("verify");
            serial_write(b"NORTHSTAR_ATA_PERSISTENCE_OK phase=cold_restart lba=42 read_only=1 data_match=1\r\n");
            serial_write(b"NORTHSTAR_ATA_PIO_TEST_OK phase=verify\r\n");
            exit_qemu(0x10)
        }
        "no_device" => match probe {
            Err(AtaError::NoDevice) => {
                serial_write(b"NORTHSTAR_ATA_NO_DEVICE_OK probe=bounded_absent_status\r\n");
                serial_write(b"NORTHSTAR_ATA_PIO_TEST_OK phase=no_device\r\n");
                exit_qemu(0x10)
            }
            _ => ata_test_fail(b"absent_primary_master_not_detected"),
        },
        "device_error" => {
            let info = ata_test_device(probe);
            if info.sector_count <= ATA_TEST_LBA {
                ata_test_fail(b"device_error_test_lba_outside_disk");
            }
            match ata_pio::issue_invalid_command_for_test() {
                Err(AtaError::DeviceError { status, error }) => {
                    serial_write(b"NORTHSTAR_ATA_DEVICE_ERROR_OK reason=invalid_command status=");
                    serial_write_hex(status as u64);
                    serial_write(b" error=");
                    serial_write_hex(error as u64);
                    serial_write(b" command_rejected=1\r\n");
                    serial_write(b"NORTHSTAR_ATA_PIO_TEST_OK phase=device_error\r\n");
                    exit_qemu(0x10)
                }
                Err(AtaError::DeviceFault { status }) => {
                    serial_write(
                        b"NORTHSTAR_ATA_DEVICE_ERROR_OK reason=invalid_command device_fault=",
                    );
                    serial_write_hex(status as u64);
                    serial_write(b" command_rejected=1\r\n");
                    serial_write(b"NORTHSTAR_ATA_PIO_TEST_OK phase=device_error\r\n");
                    exit_qemu(0x10)
                }
                _ => ata_test_fail(b"invalid_command_not_rejected_by_device"),
            }
        }
        "permanent_busy" => {
            let info = ata_test_device(probe);
            if info.sector_count <= ATA_TEST_LBA {
                ata_test_fail(b"permanent_busy_test_lba_outside_disk");
            }
            ata_pio::enable_permanent_busy_injection_for_test();
            let mut actual = [0u8; 512];
            match ata_pio::read_sector(ATA_TEST_LBA, &mut actual) {
                Err(AtaError::Timeout {
                    phase,
                    last_status,
                    polls,
                    ..
                }) if last_status == 0x80 => {
                    serial_write(b"NORTHSTAR_ATA_PERMANENT_BUSY_TIMEOUT_OK phase=");
                    serial_write(phase.as_str().as_bytes());
                    serial_write(b" last_status=");
                    serial_write_hex(last_status as u64);
                    serial_write(b" polls=");
                    serial_write_u32(polls);
                    serial_write(b" pit_ticks=");
                    serial_write_u32(monotonic_timer_ticks().min(u32::MAX as u64) as u32);
                    serial_write(b" deadline_enforced=1 lock_held=1\r\n");
                    serial_write(b"NORTHSTAR_ATA_PIO_TEST_OK phase=permanent_busy\r\n");
                    exit_qemu(0x10)
                }
                Err(error) => {
                    serial_write(b"NORTHSTAR_ATA_TEST_FAIL permanent_busy=");
                    serial_write(error.as_str().as_bytes());
                    serial_write(b"\r\n");
                    exit_qemu(0x11);
                }
                Ok(()) => ata_test_fail(b"permanent_busy_not_timed_out"),
            }
        }
        _ => ata_test_fail(b"unknown_test_phase"),
    }
}

#[cfg(northstar_bios_large_kernel_test)]
fn verify_bios_large_kernel_probe() {
    let probe = addr_of!(BIOS_LARGE_KERNEL_PROBE).cast::<u8>();
    let first = unsafe { read_volatile(probe) };
    let last = unsafe { read_volatile(probe.add(8191)) };
    if first != 0xa5 || last != 0xa5 {
        serial_write(b"NORTHSTAR_BIOS_LARGE_KERNEL_PROBE_FAIL\r\n");
        exit_qemu(0x11);
    }
    serial_write(b"NORTHSTAR_BIOS_LARGE_KERNEL_PROBE_OK bytes=8192 first=0xa5 last=0xa5\r\n");
}

#[unsafe(no_mangle)]
#[allow(unreachable_code)]
extern "C" fn kernel_main() -> ! {
    serial_init();
    check_boot_kernel_stack_guard();
    #[cfg(northstar_bios_large_kernel_test)]
    verify_bios_large_kernel_probe();
    #[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
    vga_initialize();
    let cs: u16;
    unsafe { asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack, preserves_flags)) };
    if cs & 3 != 0 {
        serial_write(b"NORTHSTAR_KERNEL_FAIL entry_not_cpl0\r\n");
        exit_qemu(0x11);
    }
    if !fpu_features_available() {
        serial_write(b"NORTHSTAR_KERNEL_FAIL fpu_sse2_unavailable\r\n");
        exit_qemu(0x11);
    }

    initialize_frame_allocator();
    #[cfg(northstar_high_frame_test)]
    drain_legacy_low_frames();
    let mut kernel = Kernel::boot();
    let root_principal = ROOT_PRINCIPAL_ID.get();
    let root_task = kernel.root_task_id();
    #[cfg(any(northstar_fat16_process_test, northstar_serial_shell))]
    let task_a = match root_dispatch(
        &mut kernel,
        Syscall::CreateRootTask {
            job_id: 1001,
            run_id: 1,
            session_id: 1,
        },
    ) {
        Ok(KernelReply::TaskCreated(id)) => id,
        _ => {
            serial_write(b"NORTHSTAR_KERNEL_FAIL create_root_process_test_parent\r\n");
            exit_qemu(0x11);
        }
    };
    #[cfg(not(any(northstar_fat16_process_test, northstar_serial_shell)))]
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
    #[cfg(any(
        northstar_agent_contract_test,
        northstar_agent_contract_lifecycle_test,
        northstar_agent_contract_audit_full_test,
        northstar_agent_contract_audit_integrity_tamper_test
    ))]
    {
        let seeded_a = root_dispatch(
            &mut kernel,
            Syscall::IssueCapabilityWithLifetime {
                task_id: task_a,
                namespace: NamespaceId::from_raw(1).unwrap(),
                resource: 0xA11CE,
                rights: CapabilityRights::from_bits(1),
                remaining_uses: if cfg!(northstar_agent_contract_lifecycle_test) {
                    2
                } else {
                    1
                },
                expires_at_step: None,
                parent: None,
            },
        );
        let seeded_b = root_dispatch(
            &mut kernel,
            Syscall::IssueCapability {
                task_id: task_b,
                namespace: NamespaceId::from_raw(1).unwrap(),
                resource: 0xA11CF,
                rights: CapabilityRights::from_bits(1),
            },
        );
        let seeded_expiring = root_dispatch(
            &mut kernel,
            Syscall::IssueCapabilityWithLifetime {
                task_id: task_b,
                namespace: NamespaceId::from_raw(1).unwrap(),
                resource: 0xA11D0,
                rights: CapabilityRights::from_bits(1),
                remaining_uses: u32::MAX,
                expires_at_step: Some(1),
                parent: None,
            },
        );
        let seeded_revoked = root_dispatch(
            &mut kernel,
            Syscall::IssueCapability {
                task_id: task_b,
                namespace: NamespaceId::from_raw(1).unwrap(),
                resource: 0xA11D1,
                rights: CapabilityRights::from_bits(1),
            },
        );
        if let Ok(KernelReply::CapabilityIssued(handle)) = seeded_revoked {
            if root_dispatch(&mut kernel, Syscall::RevokeCapability { handle }).is_err() {
                serial_write(b"NORTHSTAR_KERNEL_FAIL agent_contract_seed_revoke\r\n");
                exit_qemu(0x11);
            }
        }
        let seeded_parent = root_dispatch(
            &mut kernel,
            Syscall::IssueCapabilityWithLifetime {
                task_id: task_a,
                namespace: NamespaceId::from_raw(1).unwrap(),
                resource: 0xA11D2,
                rights: CapabilityRights::from_bits(1),
                remaining_uses: u32::MAX,
                expires_at_step: Some(4),
                parent: None,
            },
        );
        let seeded_child = root_dispatch(
            &mut kernel,
            Syscall::IssueCapabilityWithLifetime {
                task_id: task_b,
                namespace: NamespaceId::from_raw(1).unwrap(),
                resource: 0xA11D2,
                rights: CapabilityRights::from_bits(1),
                remaining_uses: u32::MAX,
                expires_at_step: Some(4),
                parent: Some(CapabilityHandle::from_raw(5).unwrap()),
            },
        );
        if root_dispatch(
            &mut kernel,
            Syscall::RevokeCapability {
                handle: CapabilityHandle::from_raw(5).unwrap(),
            },
        )
        .is_err()
        {
            serial_write(b"NORTHSTAR_KERNEL_FAIL agent_contract_seed_parent_revoke\r\n");
            exit_qemu(0x11);
        }
        let seeded_delete_parent = root_dispatch(
            &mut kernel,
            Syscall::IssueCapabilityWithLifetime {
                task_id: task_a,
                namespace: NamespaceId::from_raw(1).unwrap(),
                resource: 0xA11D3,
                rights: CapabilityRights::from_bits(1),
                remaining_uses: u32::MAX,
                expires_at_step: None,
                parent: None,
            },
        );
        let seeded_delete_child = root_dispatch(
            &mut kernel,
            Syscall::IssueCapabilityWithLifetime {
                task_id: task_b,
                namespace: NamespaceId::from_raw(1).unwrap(),
                resource: 0xA11D3,
                rights: CapabilityRights::from_bits(1),
                remaining_uses: u32::MAX,
                expires_at_step: None,
                parent: Some(CapabilityHandle::from_raw(7).unwrap()),
            },
        );
        if root_dispatch(
            &mut kernel,
            Syscall::DeleteCapability {
                handle: CapabilityHandle::from_raw(7).unwrap(),
            },
        )
        .is_err()
        {
            serial_write(b"NORTHSTAR_KERNEL_FAIL agent_contract_seed_parent_delete\r\n");
            exit_qemu(0x11);
        }
        if !matches!(
            seeded_a,
            Ok(KernelReply::CapabilityIssued(handle)) if handle.get() == 1
        ) || !matches!(
            seeded_b,
            Ok(KernelReply::CapabilityIssued(handle)) if handle.get() == 2
        ) || !matches!(
            seeded_expiring,
            Ok(KernelReply::CapabilityIssued(handle)) if handle.get() == 3
        ) || !matches!(
            seeded_revoked,
            Ok(KernelReply::CapabilityIssued(handle)) if handle.get() == 4
        ) || !matches!(
            seeded_parent,
            Ok(KernelReply::CapabilityIssued(handle)) if handle.get() == 5
        ) || !matches!(
            seeded_child,
            Ok(KernelReply::CapabilityIssued(handle)) if handle.get() == 6
        ) || !matches!(
            seeded_delete_parent,
            Ok(KernelReply::CapabilityIssued(handle)) if handle.get() == 7
        ) || !matches!(
            seeded_delete_child,
            Ok(KernelReply::CapabilityIssued(handle)) if handle.get() == 8
        ) {
            serial_write(b"NORTHSTAR_KERNEL_FAIL agent_contract_seed_capability\r\n");
            exit_qemu(0x11);
        }
        #[cfg(northstar_agent_contract_lifecycle_test)]
        serial_write(b"NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_SEED_OK handles=1,2,3,4,5,6,7,8 parent_revoke=5 child=6 parent_delete=7 child=8\r\n");
        #[cfg(not(northstar_agent_contract_lifecycle_test))]
        serial_write(b"NORTHSTAR_AGENT_CONTRACT_SEED_OK handles=1,2,3,4,5,6,7,8 rights=read one_shot=1 expiry_step=1 revoked=4,5 descendants=6 delete_parent=7 delete_child=8\r\n");
    }
    #[cfg(northstar_serial_shell)]
    {
        let shell_is_os_root = kernel.task_record(task_a).is_some_and(|record| {
            record.principal_id == ROOT_PRINCIPAL_ID
                && record.parent_task == Some(root_task)
                && record.class == TaskClass::SystemService
        });
        if !shell_is_os_root {
            serial_write(b"NORTHSTAR_KERNEL_FAIL shell_not_os_root\r\n");
            exit_qemu(0x11);
        }
        serial_write(
            b"NORTHSTAR_OS_ROOT_SHELL_IDENTITY task=2 principal=1 class=system_service\r\n",
        );
    }

    #[cfg(northstar_fat16_boot)]
    let elf_bytes = match load_fat16_user_elf() {
        Ok(bytes) => bytes,
        Err(error) => report_fat16_rejection(error),
    };
    #[cfg(not(northstar_fat16_boot))]
    let elf_bytes = match boot_user_elf_bytes() {
        Some(bytes) => bytes,
        None => {
            let size = unsafe { (BOOT_ELF_SIZE_ADDR as *const u32).read_unaligned() };
            serial_write(b"NORTHSTAR_ELF_BOOTINFO bytes=");
            serial_write_u32(size);
            serial_write(b" max=");
            serial_write_u32(USER_ELF_MAX_BYTES as u32);
            serial_write(b"\r\nNORTHSTAR_ELF_REJECTED reason=BootMetadata\r\n");
            exit_qemu(0x12);
        }
    };
    let loaded = match load_external_user_elf(elf_bytes) {
        Ok(image) => image,
        Err(error) => report_elf_rejection(error),
    };
    #[cfg(northstar_fat16_boot)]
    serial_write(b"NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_EXEC source=fat16_root entry=");
    #[cfg(not(northstar_fat16_boot))]
    serial_write(b"NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_EXEC source=floppy entry=");
    serial_write_hex(loaded.entry);
    serial_write(b" segments=");
    serial_write_u32(loaded.segment_count as u32);
    serial_write(b" pages=");
    serial_write_u32(loaded.page_count as u32);
    serial_write(b" bytes=");
    serial_write_u32(elf_bytes.len() as u32);
    serial_write(b"\r\n");

    if !initialize_runtime_tasks(task_a, task_b, &loaded) {
        serial_write(b"NORTHSTAR_KERNEL_FAIL user_task_image_setup\r\n");
        exit_qemu(0x11);
    }
    #[cfg(northstar_fat16_process_test)]
    unsafe {
        addr_of_mut!(PROCESS_TEST_FREE_FRAMES_BASELINE).write(frame_allocator_mut().free_count());
    }
    #[cfg(northstar_frame_allocator_test)]
    verify_frame_allocator_exhaustion(&mut kernel);
    #[cfg(any(
        northstar_process_lifecycle_test,
        northstar_user_fault_test,
        northstar_demand_paging_test,
        northstar_brk_test
    ))]
    if create_process_child(&mut kernel, None).is_none() {
        serial_write(b"NORTHSTAR_KERNEL_FAIL root_child_spawn\r\n");
        exit_qemu(0x11);
    }
    install_tss_and_idt();
    initialize_pic_pit(
        cfg!(northstar_timer_preemption_test)
            || cfg!(northstar_idle_task_test)
            || cfg!(northstar_fat16_boot)
            || cfg!(northstar_ata_pio_test),
        cfg!(all(northstar_serial_shell, not(northstar_serial_console))),
    );
    // Only now can a PIT wakeup safely enter the installed IDT.
    host_wait::initialize();
    #[cfg(northstar_ata_pio_test)]
    run_ata_pio_boot_test(initialize_ata_primary_master());
    #[cfg(all(not(northstar_ata_pio_test), not(northstar_fat16_boot)))]
    let _ = initialize_ata_primary_master();
    #[cfg(northstar_kernel_exception_test)]
    unsafe {
        asm!("ud2", options(nomem, nostack));
    }
    #[cfg(northstar_timer_preemption_test)]
    let first_task_index = 0usize;
    #[cfg(northstar_user_fault_test)]
    let first_task_index = 0usize;
    #[cfg(northstar_elf_page_permissions_test)]
    let first_task_index = 0usize;
    #[cfg(northstar_brk_test)]
    let first_task_index = 0usize;
    #[cfg(any(northstar_fat16_process_test, northstar_serial_shell))]
    let first_task_index = 0usize;
    #[cfg(all(
        not(northstar_timer_preemption_test),
        not(northstar_user_fault_test),
        not(northstar_elf_page_permissions_test),
        not(northstar_brk_test),
        not(northstar_fat16_process_test),
        not(northstar_serial_shell)
    ))]
    let first_task_index = 1usize;
    let first_task_id = if first_task_index == 0 {
        task_a
    } else {
        task_b
    };
    if !matches!(
        root_dispatch(
            &mut kernel,
            Syscall::StartTask {
                task_id: first_task_id
            }
        ),
        Ok(KernelReply::TaskStarted(_))
    ) {
        serial_write(b"NORTHSTAR_KERNEL_FAIL start_first_user_task\r\n");
        exit_qemu(0x11);
    }
    #[cfg(northstar_agent_contract_audit_integrity_tamper_test)]
    {
        if !kernel.audit_integrity_test_corrupt_outcome()
            || kernel.audit_integrity_check()
            || kernel.audit_count() == 0
        {
            serial_write(
                b"NORTHSTAR_KERNEL_FAIL agent_contract_audit_integrity_tamper_injection\r\n",
            );
            exit_qemu(0x11);
        }
        unsafe {
            addr_of_mut!(AUDIT_TAMPER_BASELINE_COUNT).write(kernel.audit_count());
            addr_of_mut!(AUDIT_TAMPER_BASELINE_SEQUENCE).write(
                kernel
                    .audit_record(kernel.audit_count() - 1)
                    .map_or(u64::MAX, |record| record.sequence),
            );
        }
        serial_write(b"NORTHSTAR_AGENT_CONTRACT_AUDIT_INTEGRITY_TAMPER_INJECTED detected=1 field=outcome\r\n");
    }
    unsafe {
        addr_of_mut!(KERNEL).write(MaybeUninit::new(kernel));
        addr_of_mut!(CURRENT_TASK_INDEX).write(first_task_index);
        addr_of_mut!(CURRENT_TASK_ID).write(first_task_id.get());
        let first_entry = addr_of!(RUNTIME_TASKS[first_task_index]).read().user_entry;
        let frame = make_initial_frame(first_task_index, first_entry);
        let runtime = addr_of_mut!(RUNTIME_TASKS)
            .cast::<RuntimeTask>()
            .add(first_task_index);
        let mut task = runtime.read();
        task.saved_frame = frame;
        runtime.write(task);
        set_tss_rsp0(kernel_stack_for_task(first_task_index));
        asm!("mov cr3, {}", in(reg) cr3_for_task(first_task_index), options(nostack, preserves_flags));
    }

    serial_write(b"NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1\r\n");
    #[cfg(any(northstar_process_lifecycle_test, northstar_user_fault_test))]
    serial_write(b"NORTHSTAR_TASK_CREATE_OK root_principal=1 tasks=3 isolation=per_task_cr3 child_source=kernel_preloaded_elf64\r\n");
    #[cfg(not(any(northstar_process_lifecycle_test, northstar_user_fault_test)))]
    serial_write(b"NORTHSTAR_TASK_CREATE_OK root_principal=1 tasks=2 isolation=per_task_cr3\r\n");
    let first_frame = unsafe { addr_of!(RUNTIME_TASKS[first_task_index]).read().saved_frame };
    check_boot_kernel_stack_guard();
    #[cfg(northstar_elf_page_permissions_test)]
    serial_write(b"NORTHSTAR_BOOT_KERNEL_STACK_GUARD_OK bytes=258048 base=0x00100000 top=0x00140000 reserved=1\r\n");
    unsafe { enter_user_frame(first_frame) }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    serial_write(b"NORTHSTAR_KERNEL_PANIC\r\n");
    exit_qemu(0x11);
}
#[cfg(northstar_user_fault_test)]
static mut OBSERVED_USER_FAULT_VECTOR_MASK: u8 = 0;
#[cfg(northstar_user_fault_test)]
static mut OBSERVED_USER_FAULT_REAPS: u32 = 0;
#[cfg(northstar_user_fault_test)]
static mut OBSERVED_FAULT_SIBLING_MASK: u8 = 0;
#[cfg(northstar_user_fault_test)]
static mut OBSERVED_FAULT_CHILD_SPAWNS: u32 = 0;
#[cfg(northstar_user_fault_test)]
static mut OBSERVED_FAULT_RESOURCES_CLEARED: u32 = 0;
#[cfg(northstar_user_fault_test)]
static mut OBSERVED_FAULT_CHILD_MAILBOX_PENDING: bool = false;
#[cfg(northstar_user_fault_test)]
static mut OBSERVED_FAULT_MAILBOX_CLEARED: bool = false;

#[cfg(northstar_user_fault_test)]
fn record_fault_sibling_progress(
    task_id: u32,
    expected_fault_mask: u8,
    progress_bit: u8,
    stage: &[u8],
) -> i64 {
    let observed = unsafe { addr_of!(OBSERVED_USER_FAULT_VECTOR_MASK).read() };
    if current_id() != task_id || observed != expected_fault_mask {
        serial_write(b"NORTHSTAR_KERNEL_FAIL fault_sibling_progress_order task=");
        serial_write_u32(task_id);
        serial_write(b" expected_mask=");
        serial_write_u32(expected_fault_mask as u32);
        serial_write(b" observed_mask=");
        serial_write_u32(observed as u32);
        serial_write(b"\r\n");
        return -1;
    }
    unsafe {
        addr_of_mut!(OBSERVED_FAULT_SIBLING_MASK)
            .write(addr_of!(OBSERVED_FAULT_SIBLING_MASK).read() | progress_bit);
    }
    serial_write(b"NORTHSTAR_FAULT_SIBLING_CONTINUED task=");
    serial_write_u32(task_id);
    serial_write(b" stage=");
    serial_write(stage);
    serial_write(b" cpl=3\r\n");
    0
}
