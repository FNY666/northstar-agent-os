#![no_std]
#![no_main]

use core::arch::asm;
use core::mem::{size_of, MaybeUninit};
use core::panic::PanicInfo;
use core::ptr::{
    addr_of, addr_of_mut, copy_nonoverlapping, read_volatile, write_bytes, write_volatile,
};
use core::slice::from_raw_parts;
#[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
use core::sync::atomic::AtomicU8;
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(all(
    not(any(northstar_timer_preemption_test, northstar_timer_preemption_profile)),
    not(northstar_user_fault_test)
))]
use northstar_kernel_core::AuditRecord;
use northstar_kernel_core::{
    Kernel, KernelError, KernelReply, Syscall, SyscallContext, TaskClass, TaskId, TaskState,
    ROOT_PRINCIPAL_ID, ROOT_TASK_ID,
};
#[cfg(not(any(northstar_timer_preemption_test, northstar_timer_preemption_profile)))]
use northstar_kernel_core::{Operation, Outcome};
mod trap_frame;
use trap_frame::{normalized_error_slot_valid, user_exception_is_contained_at_cpl, TrapFrame};
#[cfg(not(northstar_e1000_test))]
mod acpi;
#[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
mod acpi_power;
#[cfg(not(northstar_e1000_test))]
mod ioapic;
#[allow(dead_code)]
mod keyboard;
mod timer_preemption;
#[cfg(northstar_serial_shell)]
use keyboard::{EditAction, KeyQueue, LineEditor, ScanCodeDecoder};
mod frame_allocator;
#[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
mod rtc;
#[cfg(any(northstar_serial_shell, northstar_fat16_boot))]
mod usb_hid;
#[cfg(any(northstar_serial_shell, northstar_fat16_boot))]
mod usb_msc;
#[cfg(any(northstar_serial_shell, northstar_fat16_boot))]
mod xhci;
#[cfg(any(northstar_serial_shell, northstar_fat16_boot))]
mod xhci_safety;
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
mod anonymous_reclaim;
use anonymous_reclaim::clean_zero_page_candidate;
mod anonymous_mmap;
mod brk;
use anonymous_mmap::{MappingError, MmapState, MAX_MMAP_PAGES, MMAP_BASE, MMAP_END};
mod page_table;
#[cfg(any(northstar_fat16_boot, northstar_mmap_protection_test))]
use page_table::user_leaf_read_only_entry;
#[cfg(northstar_mmap_protection_test)]
use page_table::user_leaf_read_only_matches;
use page_table::{supervisor_leaf_entry, user_leaf_entry};
#[allow(dead_code)]
mod ata_pio;
mod dhcp;
#[cfg(northstar_fat16_boot)]
mod dhcp_lifecycle;
#[allow(dead_code)]
mod dns;
#[allow(dead_code)]
mod e1000;
#[cfg(northstar_e1000_test)]
mod e1000_test;
mod ipv4_fragment;
mod network;
mod nvme;
#[cfg(northstar_fat16_boot)]
mod os_network;
mod pci;
#[cfg(northstar_pci_msi_test)]
mod pci_msi_test;
#[allow(dead_code)]
mod tcp;
mod virtio_blk;
use ata_pio::{AtaError, DeviceInfo};
#[allow(dead_code)]
mod fat16;
#[cfg(northstar_fat16_boot)]
mod fat32_user_abi;
#[cfg(northstar_fat16_boot)]
mod file_abi;
#[cfg(northstar_fat16_boot)]
use file_abi::{FileTable, TableError, MAX_OPEN_FILES, MAX_READ_BYTES, MAX_WRITE_BYTES};
#[cfg(any(
    northstar_elf_page_permissions_test,
    northstar_kernel_smep_test,
    northstar_kernel_smap_test
))]
use page_table::NO_EXECUTE;

const PAGE_SIZE: usize = ELF_PAGE_SIZE;
const KERNEL_IDENTITY_WINDOW_SIZE: u64 = 2 * 1024 * 1024;
const KERNEL_IDENTITY_PT_COUNT: usize = 2;
const PAGE_TABLE_ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
const PAGE_PRESENT: u64 = 1;
const PAGE_WRITABLE: u64 = 1 << 1;
const PAGE_USER: u64 = 1 << 2;
const PAGE_HUGE: u64 = 1 << 7;
const CR4_MCE: u64 = 1 << 6;
const CR4_SMEP: u64 = 1 << 20;
const CR4_SMAP: u64 = 1 << 21;
const USER_BASE: u64 = 0x4000_0000;
const USER_CODE: u64 = USER_BASE;
const USER_WINDOW_SIZE: u64 = 0x20_0000;
const USER_MMAP_BASE: u64 = MMAP_BASE;
const USER_MMAP_END: u64 = MMAP_END;
const USER_STACK_PAGE: u64 = USER_BASE + USER_WINDOW_SIZE - PAGE_SIZE as u64;
const USER_STACK_GUARD_PAGE: u64 = USER_STACK_PAGE - PAGE_SIZE as u64;
const USER_PRIVATE_PAGE: u64 = USER_STACK_GUARD_PAGE - PAGE_SIZE as u64;
const USER_STACK_TOP: u64 = USER_BASE + USER_WINDOW_SIZE;
const USER_HEAP_START: u64 = USER_PRIVATE_PAGE - (MAX_DEMAND_PAGES as u64 * PAGE_SIZE as u64);
const USER_HEAP_END: u64 = USER_PRIVATE_PAGE;
const USER_ELF_WINDOW_END: u64 = USER_HEAP_START;
const _: () = assert!(USER_STACK_TOP - USER_STACK_PAGE == PAGE_SIZE as u64);
const _: () = assert!(USER_STACK_PAGE - USER_STACK_GUARD_PAGE == PAGE_SIZE as u64);
const _: () = assert!(USER_STACK_GUARD_PAGE - USER_PRIVATE_PAGE == PAGE_SIZE as u64);
const _: () = assert!(USER_HEAP_END == USER_PRIVATE_PAGE);
const _: () = assert!(USER_ELF_WINDOW_END == USER_HEAP_START);
#[cfg(all(northstar_fat16_boot, not(northstar_fat32_user_abi_test)))]
const USER_ELF_PHYS_BASE: u64 = 0x0040_0000;
#[cfg(any(not(northstar_fat16_boot), northstar_fat32_user_abi_test))]
const USER_ELF_PHYS_BASE: u64 = 0x0008_0000;
const USER_ELF_MAX_BYTES: usize = 120 * 512;
#[cfg(northstar_fat16_boot)]
const MAX_PROCESS_ELF_BYTES: usize = USER_ELF_MAX_BYTES;
#[cfg(northstar_fat16_boot)]
const MAX_PROCESS_ARGUMENT_BYTES: usize = 128;
const MAX_RUNTIME_TASKS: usize = 3;
const PAGE_TABLE_FRAME_COUNT: usize = 4;
// FAT32 mutation syscalls hold bounded path and transaction state on the kernel stack.
#[cfg(all(northstar_fat16_boot, not(northstar_fat16_process_test)))]
const PROCESS_KERNEL_STACK_PAGES: usize = 24;
#[cfg(all(northstar_fat16_boot, northstar_fat16_process_test))]
const PROCESS_KERNEL_STACK_PAGES: usize = 16;
#[cfg(northstar_fat16_boot)]
const FAT16_CHILD_KERNEL_STACK_PAGES: usize = PROCESS_KERNEL_STACK_PAGES;
#[cfg(northstar_fat16_boot)]
const MAX_OWNED_KERNEL_STACK_PAGES: usize = PROCESS_KERNEL_STACK_PAGES;
#[cfg(all(not(northstar_fat16_boot), northstar_user_fault_test))]
const USER_FAULT_TEST_KERNEL_STACK_PAGES: usize = 16;
#[cfg(all(not(northstar_fat16_boot), northstar_anon_reclaim_test))]
const ANON_RECLAIM_TEST_KERNEL_STACK_PAGES: usize = 4;
#[cfg(all(not(northstar_fat16_boot), northstar_process_lifecycle_test))]
const PROCESS_LIFECYCLE_TEST_KERNEL_STACK_PAGES: usize = 16;
#[cfg(all(not(northstar_fat16_boot), northstar_mmap_protection_test))]
const MMAP_PROTECTION_TEST_KERNEL_STACK_PAGES: usize = 4;
#[cfg(all(not(northstar_fat16_boot), northstar_user_fault_test))]
const MAX_OWNED_KERNEL_STACK_PAGES: usize = USER_FAULT_TEST_KERNEL_STACK_PAGES;
#[cfg(all(not(northstar_fat16_boot), northstar_anon_reclaim_test))]
const MAX_OWNED_KERNEL_STACK_PAGES: usize = ANON_RECLAIM_TEST_KERNEL_STACK_PAGES;
#[cfg(all(not(northstar_fat16_boot), northstar_process_lifecycle_test))]
const MAX_OWNED_KERNEL_STACK_PAGES: usize = PROCESS_LIFECYCLE_TEST_KERNEL_STACK_PAGES;
#[cfg(all(not(northstar_fat16_boot), northstar_mmap_protection_test))]
const MAX_OWNED_KERNEL_STACK_PAGES: usize = MMAP_PROTECTION_TEST_KERNEL_STACK_PAGES;
#[cfg(all(
    not(northstar_fat16_boot),
    not(northstar_user_fault_test),
    not(northstar_anon_reclaim_test),
    not(northstar_process_lifecycle_test),
    not(northstar_mmap_protection_test)
))]
const MAX_OWNED_KERNEL_STACK_PAGES: usize = 1;
// Keep full fixed capacity for page tables, user pages, kernel stacks, and
// the separate anonymous-mmap page table at each supported task limit.
const MAX_TASK_OWNED_FRAMES: usize = MAX_ELF_PAGES
    + PAGE_TABLE_FRAME_COUNT
    + 2
    + MAX_OWNED_KERNEL_STACK_PAGES
    + MAX_DEMAND_PAGES
    + MAX_MMAP_PAGES
    + 1;
const FRAME_TEST_POOL_FRAMES: usize = 24;
const ANON_RECLAIM_TEST_POOL_FRAMES: usize = 32;
#[cfg(northstar_high_frame_test)]
const HIGH_FRAME_TEST_LOW_END: u64 = 0x0400_0000;
#[cfg(any(not(northstar_fat16_boot), northstar_fat32_user_abi_test))]
const BOOT_ELF_SIZE_ADDR: u64 = 0x0600;
const KERNEL_CODE_SELECTOR: u16 = 0x18;
const USER_DATA_SELECTOR: u64 = 0x23;
const USER_CODE_SELECTOR: u64 = 0x2b;
const TSS_SELECTOR: u16 = 0x30;
const IDT_TIMER_VECTOR: u64 = 32;
const IDT_PIC_IRQ_VECTOR_START: u64 = 34;
const IDT_PIC_IRQ_VECTOR_END: u64 = 47;
const IDT_APIC_SPURIOUS_VECTOR: u64 = 255;
const IDT_KEYBOARD_VECTOR: u64 = 33;
#[cfg(all(
    northstar_serial_shell,
    not(northstar_serial_console),
    not(northstar_e1000_test)
))]
const IDT_XHCI_MSI_VECTOR: u64 = 97;
const IDT_SYSCALL_VECTOR: u64 = 128;
const IDT_DIVIDE_ERROR_VECTOR: u64 = 0;
const IDT_BREAKPOINT_VECTOR: u64 = 3;
const IDT_INVALID_OPCODE_VECTOR: u64 = 6;
const IDT_NMI_VECTOR: u64 = 2;
const IDT_DOUBLE_FAULT_VECTOR: u64 = 8;
const IDT_MACHINE_CHECK_VECTOR: u64 = 18;
const IDT_GENERAL_PROTECTION_VECTOR: u64 = 13;
const IDT_PAGE_FAULT_VECTOR: u64 = 14;
#[cfg(northstar_user_fault_test)]
const IDT_ALIGNMENT_CHECK_VECTOR: u64 = 17;
#[cfg(northstar_user_fault_test)]
const CR0_ALIGNMENT_MASK: u64 = 1 << 18;
#[cfg(northstar_user_fault_test)]
const RFLAGS_ALIGNMENT_MASK: u64 = 1 << 18;
const PIT_INPUT_HZ: u32 = 1_193_182;
const PIT_TARGET_HZ: u32 = 100;
#[cfg(not(northstar_e1000_test))]
const LAPIC_BASE_MSR: u32 = 0x1b;
#[cfg(not(northstar_e1000_test))]
const LAPIC_TIMER_VECTOR: u32 = IDT_TIMER_VECTOR as u32;
#[cfg(not(northstar_e1000_test))]
const LAPIC_SPURIOUS_VECTOR: u32 = 0xff;
#[cfg(not(northstar_e1000_test))]
const LAPIC_EOI_OFFSET: usize = 0x0b0;
#[cfg(not(northstar_e1000_test))]
const LAPIC_SVR_OFFSET: usize = 0x0f0;
#[cfg(not(northstar_e1000_test))]
const LAPIC_LVT_TIMER_OFFSET: usize = 0x320;
#[cfg(not(northstar_e1000_test))]
const LAPIC_INITIAL_COUNT_OFFSET: usize = 0x380;
#[cfg(not(northstar_e1000_test))]
const LAPIC_CURRENT_COUNT_OFFSET: usize = 0x390;
#[cfg(not(northstar_e1000_test))]
const LAPIC_DIVIDE_CONFIG_OFFSET: usize = 0x3e0;
#[cfg(not(northstar_e1000_test))]
const PIT2_CALIBRATION_EDGES: usize = 32;
#[cfg(not(northstar_e1000_test))]
const MAX_PIT_EDGE_POLLS: usize = 5_000_000;
#[cfg(not(northstar_e1000_test))]
const LAPIC_TIMER_DIVIDE_BY_16: u32 = 0x3;

const SYS_REPORT: u64 = 1;
const SYS_YIELD: u64 = 2;
const SYS_EXIT: u64 = 3;
const SYS_TERMINATE: u64 = 4;
const SYS_IPC_SEND: u64 = 5;
const SYS_IPC_RECEIVE: u64 = 6;
const SYS_SLEEP: u64 = 7;
const SYS_CREATE: u64 = 8;
const SYS_BRK: u64 = 9;
const SYS_MMAP: u64 = 20;
const SYS_MUNMAP: u64 = 21;
#[cfg(any(northstar_fat16_boot, northstar_mmap_protection_test))]
const SYS_MMAP_PROTECT_READ_ONLY: u64 = 86;
#[cfg(northstar_fat16_boot)]
const SYS_FS_OPEN: u64 = 10;
#[cfg(northstar_fat16_boot)]
const SYS_FS_READ: u64 = 11;
#[cfg(northstar_fat16_boot)]
const SYS_FS_CLOSE: u64 = 12;
#[cfg(northstar_fat16_boot)]
const SYS_FS_SEEK: u64 = 55;
#[cfg(northstar_fat16_boot)]
const SYS_FS_STAT: u64 = 56;
#[cfg(northstar_fat16_boot)]
const SYS_FS_PREAD: u64 = 57;
#[cfg(northstar_fat16_boot)]
const SYS_FS_PWRITE: u64 = 58;
#[cfg(northstar_fat16_boot)]
const SYS_FAT32_STAT: u64 = fat32_user_abi::SYS_FAT32_STAT;
#[cfg(northstar_fat16_boot)]
const SYS_FAT32_PREAD: u64 = fat32_user_abi::SYS_FAT32_PREAD;
#[cfg(northstar_fat16_boot)]
const SYS_FAT32_READDIR_UNICODE: u64 = fat32_user_abi::SYS_FAT32_READDIR_UNICODE;
#[cfg(northstar_fat16_boot)]
const SYS_FAT32_CREATE: u64 = fat32_user_abi::SYS_FAT32_CREATE;
#[cfg(northstar_fat16_boot)]
const SYS_FAT32_PWRITE: u64 = fat32_user_abi::SYS_FAT32_PWRITE;
#[cfg(northstar_fat16_boot)]
const SYS_FAT32_UNLINK: u64 = fat32_user_abi::SYS_FAT32_UNLINK;
#[cfg(northstar_fat16_boot)]
const SYS_FAT32_MKDIR: u64 = fat32_user_abi::SYS_FAT32_MKDIR;
#[cfg(northstar_fat16_boot)]
const SYS_FAT32_RMDIR: u64 = fat32_user_abi::SYS_FAT32_RMDIR;
#[cfg(northstar_fat16_boot)]
const SYS_FAT32_REMOVE_TREE: u64 = fat32_user_abi::SYS_FAT32_REMOVE_TREE;
#[cfg(northstar_fat16_boot)]
const SYS_FAT32_RENAME: u64 = fat32_user_abi::SYS_FAT32_RENAME;
#[cfg(northstar_fat16_boot)]
const SYS_PROCESS_SPAWN: u64 = 13;
#[cfg(northstar_fat16_boot)]
const SYS_PROCESS_WAIT: u64 = 14;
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
const SYS_FS_READDIR: u64 = 44;
#[cfg(northstar_fat16_boot)]
const SYS_FS_MKDIR: u64 = 45;
#[cfg(northstar_fat16_boot)]
const SYS_FS_UNLINK: u64 = 46;
#[cfg(northstar_fat16_boot)]
const SYS_FS_RMDIR: u64 = 47;
#[cfg(northstar_fat16_boot)]
const SYS_FS_RENAME: u64 = 48;
#[cfg(northstar_fat16_boot)]
const SYS_FS_APPEND_OPEN: u64 = 49;
#[cfg(northstar_fat16_boot)]
const SYS_FS_TRUNCATE: u64 = 50;
#[cfg(northstar_fat16_boot)]
const SYS_FS_CHMOD: u64 = 51;
#[cfg(northstar_fat16_boot)]
const SYS_FS_MKDIRS: u64 = 52;
#[cfg(northstar_fat16_boot)]
const SYS_FS_REMOVE_TREE: u64 = 53;
#[cfg(northstar_fat16_boot)]
const SYS_FS_SPACE: u64 = 54;
#[cfg(northstar_fat16_boot)]
const SYS_FS_COPY_TREE: u64 = 74;
#[cfg(northstar_fat16_boot)]
const SYS_FS_CHDIR: u64 = 75;
#[cfg(northstar_fat16_boot)]
const SYS_FS_GETCWD: u64 = 76;
#[cfg(northstar_fat16_boot)]
const SYS_FS_READDIR_LONG: u64 = 79;
#[cfg(northstar_fat16_boot)]
const SYS_FS_READDIR_UNICODE: u64 = 80;
#[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
const SYS_ACPI_REBOOT: u64 = 81;
#[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
const SYS_ACPI_POWEROFF: u64 = 82;
// RTC_READ ABI 83: RDI=user output pointer, RSI=exact capacity 7. The output
// is year as little-endian u16 followed by month/day/hour/minute/second u8s;
// there is no padding or terminator. Any task may read, but the whole output
// range must be mapped writable user memory. Return 0, -14 (bad address),
// -22 (wrong capacity), or -5 (invalid/unavailable RTC). UTC is an assumption
// about firmware's RTC policy, not something this interface can verify. The
// optional FADT century index is validated and cached during IRQ-disabled boot;
// the syscall never rescans ACPI in its interrupt-disabled context.
#[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
const SYS_RTC_READ: u64 = 83;
// MONOTONIC_TICKS ABI 84 returns the kernel's saturating u64 scheduler tick
// count since boot, in nominal 100 Hz PIT ticks (not nanoseconds). SLEEP_UNTIL
// ABI 85 takes an absolute tick deadline in RDI and returns immediately when
// it is already reached, otherwise blocking until the timer reaches it. The
// interrupt-gate syscall path keeps the tick check and sleeper registration
// atomic with respect to timer IRQs. Neither syscall reads or changes the RTC.
#[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
const SYS_MONOTONIC_TICKS: u64 = 84;
#[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
const SYS_SLEEP_UNTIL: u64 = 85;
#[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
const RTC_USER_ABI_BYTES: usize = 7;
#[cfg(northstar_fat16_boot)]
const SYS_NET_PING: u64 = 22;
#[cfg(northstar_fat16_boot)]
const SYS_NET_UDP_SEND: u64 = 23;
#[cfg(northstar_fat16_boot)]
const SYS_NET_UDP_RECV: u64 = 24;
#[cfg(northstar_fat16_boot)]
const SYS_NET_DHCP: u64 = 25;
#[cfg(northstar_fat16_boot)]
const SYS_NET_DNS_RESOLVE_A: u64 = 26;
#[cfg(northstar_fat16_boot)]
const SYS_NET_ROUTE_STATUS: u64 = 27;
#[cfg(northstar_fat16_boot)]
const SYS_NET_TCP_ECHO: u64 = 28;
#[cfg(northstar_fat16_boot)]
const SYS_NET_TCP_SERVE: u64 = 29;
#[cfg(northstar_fat16_boot)]
const SYS_NET_TCP_SOCKET_CONNECT: u64 = 30;
#[cfg(northstar_fat16_boot)]
const SYS_NET_TCP_SOCKET_SEND: u64 = 31;
#[cfg(northstar_fat16_boot)]
const SYS_NET_TCP_SOCKET_RECV: u64 = 32;
#[cfg(northstar_fat16_boot)]
const SYS_NET_TCP_SOCKET_CLOSE: u64 = 33;
#[cfg(northstar_fat16_boot)]
const SYS_NET_TCP_SOCKET_BIND: u64 = 34;
#[cfg(northstar_fat16_boot)]
const SYS_NET_TCP_SOCKET_LISTEN: u64 = 35;
#[cfg(northstar_fat16_boot)]
const SYS_NET_TCP_SOCKET_ACCEPT: u64 = 36;
#[cfg(northstar_fat16_boot)]
const SYS_NET_TCP_SOCKET_CLOSE_LISTENER: u64 = 37;
#[cfg(northstar_fat16_boot)]
const SYS_NET_UDP_SOCKET_OPEN: u64 = 38;
#[cfg(northstar_fat16_boot)]
const SYS_NET_UDP_SOCKET_BIND: u64 = 39;
#[cfg(northstar_fat16_boot)]
const SYS_NET_UDP_SOCKET_SENDTO: u64 = 40;
#[cfg(northstar_fat16_boot)]
const SYS_NET_UDP_SOCKET_RECVFROM: u64 = 41;
#[cfg(northstar_fat16_boot)]
const SYS_NET_UDP_SOCKET_CLOSE: u64 = 42;
#[cfg(northstar_fat16_boot)]
const SYS_NET_CONFIG_SNAPSHOT: u64 = 43;
#[cfg(northstar_fat16_boot)]
const SYS_NET_TCP_SOCKET_SHUTDOWN_WRITE: u64 = 77;
#[cfg(northstar_fat16_boot)]
const SYS_NET_TCP_SOCKET_RECV_WAITALL: u64 = 78;
#[cfg(northstar_fat16_boot)]
const MAX_TTY_LINE_BYTES: usize = 640;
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
const ABI_NO_MEMORY: i64 = -12;
const ABI_UNSUPPORTED: i64 = -38;
const ABI_INVALID_ARGUMENT: i64 = -22;
#[cfg(northstar_fat16_boot)]
const ABI_BAD_ADDRESS: i64 = -14;
#[cfg(northstar_fat16_boot)]
const ABI_MESSAGE_TOO_LARGE: i64 = -90;
#[cfg(northstar_fat16_boot)]
const ABI_BAD_DESCRIPTOR: i64 = -9;
#[cfg(northstar_fat16_boot)]
const ABI_NOT_WRITABLE: i64 = -13;
#[cfg(northstar_fat16_boot)]
const ABI_TOO_MANY_FILES: i64 = -24;
#[cfg(northstar_fat16_boot)]
const ABI_FILE_NOT_FOUND: i64 = -2;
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
const ABI_BUSY: i64 = -16;
#[cfg(northstar_fat16_boot)]
const ABI_IS_DIRECTORY: i64 = -21;
#[cfg(northstar_fat16_boot)]
const ABI_NOT_DIRECTORY: i64 = -20;
#[cfg(northstar_fat16_boot)]
const ABI_DIRECTORY_NOT_EMPTY: i64 = -39;
#[cfg(northstar_fat16_boot)]
const ABI_DIRECTORY_CYCLE: i64 = -40;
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
static BIOS_LARGE_KERNEL_PROBE: [u8; 16] = [0xa5; 16];

#[repr(C, align(4096))]
struct Page([u8; PAGE_SIZE]);

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct PciPageTable([u64; 512]);

const PCI_MMIO_PT_CAPACITY: usize = 16;
static mut PCI_MMIO_PD: PciPageTable = PciPageTable([0; 512]);
static mut PCI_MMIO_PTS: [PciPageTable; PCI_MMIO_PT_CAPACITY] =
    [PciPageTable([0; 512]); PCI_MMIO_PT_CAPACITY];
static mut PCI_MMIO_PD_INDICES: [usize; PCI_MMIO_PT_CAPACITY] = [usize::MAX; PCI_MMIO_PT_CAPACITY];
static mut PCI_MMIO_PT_COUNT: usize = 0;
static mut PCI_MMIO_MAPPING_READY: bool = false;
static mut PCI_MMIO_LAST_FAILURE_REASON: u8 = 0;
static mut PCI_MMIO_LAST_FAILURE_BASE: u64 = 0;
static mut PCI_MMIO_LAST_FAILURE_SIZE: u32 = 0;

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
#[repr(C, align(4096))]
struct DoubleFaultStack([u8; PAGE_SIZE]);
#[repr(C, align(4096))]
struct NmiStack([u8; PAGE_SIZE]);
#[repr(C, align(4096))]
struct MachineCheckStack([u8; PAGE_SIZE]);
#[repr(C)]
struct MachineCheckFrame {
    vector: u64,
    synthetic_error_code: u64,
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
    heap_reclaimed: [bool; MAX_DEMAND_PAGES],
    kernel_stack_top: u64,
    user_entry: u64,
    saved_frame: *mut TrapFrame,
    dynamic_child: bool,
    cwd: [u8; fat16::MAX_PATH_BYTES],
    cwd_len: u16,
    #[cfg(northstar_fat16_boot)]
    http_get_network_capability: bool,
    #[cfg(northstar_fat16_boot)]
    http_serve_network_capability: bool,
    fault_record: Option<UserFaultRecord>,
    owned_frames: OwnedFrames,
    mmap_state: MmapState,
    mmap_page_table_frame: u64,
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
    instruction_pointer: u64,
}

const EMPTY_RUNTIME_TASK: RuntimeTask = RuntimeTask {
    task_id: ROOT_TASK_ID,
    cr3: 0,
    heap_break: USER_HEAP_START,
    heap_frames: [0; MAX_DEMAND_PAGES],
    heap_reclaimed: [false; MAX_DEMAND_PAGES],
    kernel_stack_top: 0,
    user_entry: 0,
    saved_frame: core::ptr::null_mut(),
    dynamic_child: false,
    cwd: [0; fat16::MAX_PATH_BYTES],
    cwd_len: 0,
    #[cfg(northstar_fat16_boot)]
    http_get_network_capability: false,
    #[cfg(northstar_fat16_boot)]
    http_serve_network_capability: false,
    fault_record: None,
    owned_frames: EMPTY_OWNED_FRAMES,
    mmap_state: MmapState::empty(),
    mmap_page_table_frame: 0,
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
// CMOS index 0 is the no-hint sentinel; startup publishes this once before any
// user task or syscall can run.
#[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
static RTC_CENTURY_REGISTER_CACHE: AtomicU8 = AtomicU8::new(0);
static mut IDT: [IdtEntry; 256] = [EMPTY_IDT_ENTRY; 256];
#[cfg(northstar_e1000_test)]
static mut E1000_TEST_IDT: [IdtEntry; 48] = [EMPTY_IDT_ENTRY; 48];
static mut TSS_BYTES: TssBytes = TssBytes([0; 104]);
static mut DOUBLE_FAULT_STACK: DoubleFaultStack = DoubleFaultStack([0; PAGE_SIZE]);
static mut NMI_STACK: NmiStack = NmiStack([0; PAGE_SIZE]);
static mut MACHINE_CHECK_STACK: MachineCheckStack = MachineCheckStack([0; PAGE_SIZE]);
#[unsafe(no_mangle)]
static mut NORTHSTAR_NMI_ENTRY_COUNT: u64 = 0;
#[unsafe(no_mangle)]
static mut NORTHSTAR_NMI_LAST_FRAME_RSP: u64 = 0;
#[unsafe(no_mangle)]
static mut NORTHSTAR_NMI_TEST_EXPECTED_RSP: u64 = 0;
#[cfg(northstar_kernel_machine_check_test)]
static mut NORTHSTAR_MCE_TEST_RSP0_BEFORE: u64 = 0;
#[unsafe(no_mangle)]
static mut NORTHSTAR_MCE_TEST_EXPECTED_RSP: u64 = 0;
#[unsafe(no_mangle)]
static mut NORTHSTAR_MCE_TEST_EXPECTED_RFLAGS: u64 = 0;
static mut RUNTIME_TASKS: [RuntimeTask; MAX_RUNTIME_TASKS] =
    [EMPTY_RUNTIME_TASK; MAX_RUNTIME_TASKS];
#[cfg(northstar_fat16_boot)]
const TCP_SOCKET_SYSCALL_CHUNK_BYTES: usize = tcp::MAX_SHELL_STREAM_BYTES;
static mut FRAME_ALLOCATOR: FrameAllocator = FrameAllocator::empty();
#[cfg(northstar_fat16_boot)]
static mut FAT16_DEVICE_SECTORS: u32 = 0;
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
#[unsafe(link_section = ".bss.early_scratch")]
static mut TTY_WRITE_SCRATCH: [u8; MAX_TTY_WRITE_BYTES] = [0; MAX_TTY_WRITE_BYTES];
#[cfg(northstar_fat16_boot)]
static mut FAT16_ROOT_LIST_SCRATCH: [[u8; 11]; MAX_FS_LIST_ENTRIES] =
    [[0; 11]; MAX_FS_LIST_ENTRIES];
#[cfg(northstar_fat16_boot)]
#[unsafe(link_section = ".bss.early_scratch")]
static mut FAT16_DIRECTORY_LIST_SCRATCH: [fat16::DirectoryEntry; MAX_FS_LIST_ENTRIES] =
    [fat16::DirectoryEntry {
        name: [0; 11],
        attributes: 0,
        size: 0,
    }; MAX_FS_LIST_ENTRIES];
#[cfg(northstar_fat16_boot)]
#[unsafe(link_section = ".bss.early_scratch")]
static mut FAT16_LONG_DIRECTORY_LIST_SCRATCH: [fat16::LongDirectoryEntry; MAX_FS_LIST_ENTRIES] =
    [fat16::LongDirectoryEntry {
        name: [0; fat16::MAX_LFN_NAME_BYTES + 1],
        short_name: [0; 11],
        attributes: 0,
        size: 0,
        has_long_name: 0,
    }; MAX_FS_LIST_ENTRIES];
#[cfg(northstar_fat16_boot)]
#[unsafe(link_section = ".bss.early_scratch")]
static mut FAT16_UNICODE_DIRECTORY_LIST_SCRATCH: [fat16::UnicodeLongDirectoryEntry;
    MAX_FS_LIST_ENTRIES] = [fat16::UnicodeLongDirectoryEntry {
    name: [0; fat16::MAX_LFN_UTF8_BYTES + 1],
    short_name: [0; 11],
    attributes: 0,
    size: 0,
    has_long_name: 0,
}; MAX_FS_LIST_ENTRIES];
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
const KEYBOARD_SOURCE_PS2: u8 = 1;
#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
const KEYBOARD_SOURCE_XHCI: u8 = 2;
#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
const KEYBOARD_SOURCE_XHCI_MSI: u8 = 3;
#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
static mut TTY_LINE_EDITOR: LineEditor = LineEditor::new();
#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
static mut KEYBOARD_INPUT_REPORTED: bool = false;
#[cfg(all(
    northstar_serial_shell,
    not(northstar_serial_console),
    not(northstar_e1000_test)
))]
static mut XHCI_MSI_EOI_COUNT: u32 = 0;
#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
static mut KEYBOARD_INPUT_SOURCE: u8 = 0;
#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
static mut VGA_ROW: usize = 0;
#[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
static mut VGA_COLUMN: usize = 0;
static mut NX_ENABLED: bool = false;
static KERNEL_SMAP_ENABLED: AtomicBool = AtomicBool::new(false);
#[cfg(northstar_kernel_wx_test)]
#[used]
#[unsafe(link_section = ".rodata.northstar_kernel_wx_probe")]
static KERNEL_WX_RODATA_PROBE: u8 = 0xa5;
#[cfg(northstar_kernel_wx_test)]
#[used]
#[unsafe(link_section = ".data.northstar_kernel_wx_probe")]
static mut KERNEL_WX_DATA_PROBE: u8 = 0x3c;
#[cfg(northstar_kernel_wx_test)]
#[used]
#[unsafe(link_section = ".bss.northstar_kernel_wx_probe")]
static mut KERNEL_WX_BSS_PROBE: u8 = 0;
#[cfg(northstar_kernel_wx_test)]
static mut KERNEL_WX_EXPECTED_ADDRESS: u64 = 0;
#[cfg(northstar_kernel_wx_test)]
static mut KERNEL_WX_EXPECTED_RIP: u64 = 0;
#[cfg(northstar_kernel_wx_test)]
static mut KERNEL_WX_EXPECTED_RESUME: u64 = 0;
#[cfg(northstar_kernel_wx_test)]
static mut KERNEL_WX_EXPECTED_KIND: u8 = 0;
#[cfg(northstar_kernel_wx_test)]
static mut KERNEL_WX_FAULT_MASK: u8 = 0;
#[cfg(northstar_kernel_smep_test)]
static mut KERNEL_SMEP_EXPECTED_ADDRESS: u64 = 0;
#[cfg(northstar_kernel_smep_test)]
static mut KERNEL_SMEP_EXPECTED_RIP: u64 = 0;
#[cfg(northstar_kernel_smep_test)]
static mut KERNEL_SMEP_EXPECTED_RESUME: u64 = 0;
#[cfg(northstar_kernel_smep_test)]
static mut KERNEL_SMEP_FAULT_OBSERVED: bool = false;
#[cfg(northstar_kernel_smap_test)]
static mut KERNEL_SMAP_EXPECTED_ADDRESS: u64 = 0;
#[cfg(northstar_kernel_smap_test)]
static mut KERNEL_SMAP_EXPECTED_RIP: u64 = 0;
#[cfg(northstar_kernel_smap_test)]
static mut KERNEL_SMAP_EXPECTED_RESUME: u64 = 0;
#[cfg(northstar_kernel_smap_test)]
static mut KERNEL_SMAP_EXPECTED_ERROR: u64 = 0;
#[cfg(northstar_kernel_smap_test)]
static mut KERNEL_SMAP_EXPECTED_KIND: u8 = 0;
#[cfg(northstar_kernel_smap_test)]
static mut KERNEL_SMAP_FAULT_MASK: u8 = 0;
#[cfg(northstar_kernel_smap_test)]
static mut KERNEL_USERCOPY_FAULT_PTE: *mut u64 = core::ptr::null_mut();
#[cfg(northstar_kernel_smap_test)]
static mut KERNEL_USERCOPY_FAULT_PAGE: u64 = 0;
#[cfg(northstar_kernel_smap_test)]
static mut KERNEL_USERCOPY_FAULT_MASK: u8 = 0;
#[cfg(northstar_kernel_smap_test)]
static mut KERNEL_USERCOPY_LAST_ADDRESS: u64 = 0;
#[cfg(northstar_kernel_smap_test)]
static mut KERNEL_USERCOPY_LAST_ERROR: u64 = 0;
#[cfg(northstar_kernel_smap_test)]
static mut KERNEL_USERCOPY_LAST_RIP: u64 = 0;
#[cfg(northstar_kernel_smap_test)]
static mut KERNEL_USERCOPY_LAST_SAVED_AC: bool = false;
#[unsafe(no_mangle)]
static mut USER_FPU_STATES: [FpuState; MAX_RUNTIME_TASKS] = [FpuState([0; 512]); MAX_RUNTIME_TASKS];
#[unsafe(no_mangle)]
static mut CURRENT_TASK_INDEX: usize = 0;
static mut CURRENT_TASK_ID: u32 = ROOT_TASK_ID.get();
static mut OBSERVED_RING3_MASK: u8 = 0;
static mut OBSERVED_SWITCHES: u32 = 0;
static mut OBSERVED_DENIAL: bool = false;
static mut OBSERVED_PRIVATE_WRITE: bool = false;
static mut OBSERVED_ELF_DATA_WRITE: bool = false;
static mut OBSERVED_USER_FAULT: bool = false;
#[cfg(northstar_mmap_protection_test)]
static mut OBSERVED_MMAP_PROTECTION_EXPECTED_RIP: u64 = 0;
#[cfg(northstar_mmap_protection_test)]
static mut OBSERVED_MMAP_PROTECTION_PROTECT_OK: bool = false;
#[cfg(northstar_mmap_protection_test)]
static mut OBSERVED_MMAP_PROTECTION_INVALID_REJECTED: bool = false;
#[cfg(northstar_mmap_protection_test)]
static mut OBSERVED_MMAP_PROTECTION_REPEAT_DENIED: bool = false;
#[cfg(northstar_mmap_protection_test)]
static mut OBSERVED_MMAP_PROTECTION_LAZY_MAP: bool = false;
#[cfg(northstar_mmap_protection_test)]
static mut OBSERVED_MMAP_PROTECTION_FAULT_VERIFIED: bool = false;
#[cfg(northstar_mmap_protection_test)]
static mut OBSERVED_MMAP_PROTECTION_SIBLING_AFTER_FAULT: bool = false;
#[cfg(northstar_elf_page_permissions_test)]
static mut OBSERVED_ELF_PTE_VALID_ACCESS: bool = false;
#[cfg(northstar_elf_page_permissions_test)]
static mut OBSERVED_ELF_PERMISSION_FAULT_MASK: u8 = 0;
static mut OBSERVED_TIMER_TICKS: u32 = 0;
static mut OBSERVED_TIMER_PREEMPTIONS: u32 = 0;
static mut OBSERVED_TIMER_A_DONE: bool = false;
static mut OBSERVED_TIMER_B_DONE: bool = false;
#[cfg(not(northstar_e1000_test))]
static mut LAPIC_MMIO_BASE: u64 = 0;
#[cfg(not(northstar_e1000_test))]
static mut LAPIC_APIC_ACTIVE: bool = false;
static mut LAPIC_TIMER_ACTIVE: bool = false;
#[cfg(not(northstar_e1000_test))]
static mut IOAPIC_ROUTED_IRQS: u16 = 0;
#[cfg(not(northstar_e1000_test))]
static mut IOAPIC_ROUTE_RECORDS: [IoApicRouteRecord; 2] = [IoApicRouteRecord::EMPTY; 2];
#[cfg(not(northstar_e1000_test))]
#[derive(Clone, Copy)]
struct IoApicRouteRecord {
    active: bool,
    irq: u8,
    vector: u8,
    id: u8,
    pin: u8,
    gsi: u32,
    address: u64,
    active_low: bool,
    level_triggered: bool,
}
#[cfg(not(northstar_e1000_test))]
impl IoApicRouteRecord {
    const EMPTY: Self = Self {
        active: false,
        irq: 0,
        vector: 0,
        id: 0,
        pin: 0,
        gsi: 0,
        address: 0,
        active_low: false,
        level_triggered: false,
    };
}
static mut OBSERVED_FPU_A_OK: bool = false;
static mut OBSERVED_FPU_B_OK: bool = false;
static mut OBSERVED_IPC_SEND: bool = false;
static mut OBSERVED_IPC_RECEIVE: bool = false;
static mut OBSERVED_IPC_BLOCK: bool = false;
static mut OBSERVED_IPC_WAKE: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_USER_READDIR: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_USER_READ: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_SEEK: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_PREAD: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_PWRITE: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_USER_WRITE: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_APPEND_OPEN: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_TRUNCATE: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_TRUNCATE_COLD_BOOT: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_CHMOD: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_CHMOD_COLD_BOOT: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_USER_WRITE_CAPACITY: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_USER_NO_SPACE: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_MKDIR: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_MKDIR_COLD_BOOT: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_MKDIR_NOSPACE: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_USER_UNLINK: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_USER_UNLINK_NOSPACE: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_RMDIR: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_RMDIR_COLD_BOOT: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_REMOVE_TREE: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_RENAME: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_RENAME_COLD_BOOT: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_COLD_BOOT_READBACK: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_DESCRIPTOR_ISOLATION: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_NON_ROOT_DENIED: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_EXIT_CLEANUP: bool = false;
#[cfg(northstar_fat16_user_abi_test)]
static mut OBSERVED_FS_FAULT_CLEANUP: bool = false;
static mut OBSERVED_IDLE_ENTERED: bool = false;
static mut OBSERVED_IDLE_ALL_USER_BLOCKED: bool = false;
static mut OBSERVED_IDLE_TICK: bool = false;
static mut OBSERVED_IDLE_WAKE: bool = false;
static mut OBSERVED_IDLE_USER_RESUMED: bool = false;
#[cfg(northstar_anon_reclaim_test)]
static mut OBSERVED_ANON_RECLAIM_BASE_FREE: usize = 0;
#[cfg(northstar_anon_reclaim_test)]
static mut OBSERVED_ANON_MMAP_FREE_BEFORE: usize = 0;
#[cfg(northstar_anon_reclaim_test)]
static mut OBSERVED_ANON_MMAP_FREE_AFTER: usize = 0;
#[cfg(northstar_anon_reclaim_test)]
static mut OBSERVED_ANON_HEAP_RECLAIMS_BEFORE_MMAP: u16 = 0;
#[cfg(northstar_anon_reclaim_test)]
static mut OBSERVED_ANON_HEAP_BASE_FRAMES: [u64; 2] = [0; 2];
#[cfg(northstar_anon_reclaim_test)]
static mut OBSERVED_ANON_HEAP_RECLAIMS: u16 = 0;
#[cfg(northstar_anon_reclaim_test)]
static mut OBSERVED_ANON_MMAP_RECLAIMS: u16 = 0;
#[cfg(northstar_anon_reclaim_test)]
static mut OBSERVED_ANON_HEAP_REFAULTS: u16 = 0;
#[cfg(northstar_anon_reclaim_test)]
static mut OBSERVED_ANON_MMAP_REFAULTS: u16 = 0;
#[cfg(northstar_anon_reclaim_test)]
static mut OBSERVED_ANON_HEAP_DIRTY_PRESERVED: bool = false;
#[cfg(northstar_anon_reclaim_test)]
static mut OBSERVED_ANON_MMAP_DIRTY_PRESERVED: bool = false;
#[cfg(northstar_anon_reclaim_test)]
static mut OBSERVED_ANON_CR3_ISOLATION: bool = false;
#[cfg(northstar_anon_reclaim_test)]
static mut OBSERVED_ANON_RECLAIM_FINAL_CHECK: bool = false;
#[cfg(any(northstar_demand_paging_test, northstar_brk_test))]
static mut OBSERVED_DEMAND_PAGE_COUNTS: [u8; MAX_RUNTIME_TASKS] = [0; MAX_RUNTIME_TASKS];
#[cfg(northstar_brk_test)]
static mut OBSERVED_MMAP_FRAME_COUNTS: [u8; MAX_RUNTIME_TASKS] = [0; MAX_RUNTIME_TASKS];
#[cfg(northstar_demand_paging_test)]
static mut OBSERVED_DEMAND_USER_CHECK_A: bool = false;
#[cfg(northstar_demand_paging_test)]
static mut OBSERVED_DEMAND_CHILD_CHECK: bool = false;
#[cfg(northstar_brk_test)]
static mut OBSERVED_BRK_TASK_A_CHECK: bool = false;
#[cfg(northstar_brk_test)]
static mut OBSERVED_BRK_CHILD_CHECK: bool = false;
#[cfg(northstar_brk_test)]
static mut OBSERVED_MMAP_CHILD_UNMAP_CHECK: bool = false;
#[cfg(northstar_brk_test)]
static mut OBSERVED_MMAP_CHILD_EXIT_CLEANUP_CHECK: bool = false;
#[cfg(northstar_brk_test)]
static mut OBSERVED_MMAP_PARENT_CLEANUP_CHECK: bool = false;
#[cfg(northstar_brk_test)]
static mut OBSERVED_MMAP_ROOT_SIBLING_CHECK: bool = false;
#[cfg(northstar_brk_test)]
static mut OBSERVED_MMAP_ROOT_SIBLING_UNMAP_CHECK: bool = false;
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
#[cfg(northstar_fat16_boot)]
static mut OBSERVED_IDLE_NETWORK_PUMP: bool = false;

static mut ELF_LOAD_SCRATCH: ElfPageSet = ElfPageSet([[0; PAGE_SIZE]; MAX_ELF_PAGES]);
static mut IDLE_KERNEL_STACK: Page = Page([0; PAGE_SIZE]);
#[unsafe(no_mangle)]
static mut IDLE_FPU_STATE: FpuState = FpuState([0; 512]);
#[allow(dead_code)]
#[unsafe(no_mangle)]
static mut E1000_TEST_IRQ_FPU_STATE: FpuState = FpuState([0; 512]);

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
    fn isr_e1000_test();
    fn isr_spurious();
    static mut gdt_tss_low: u64;
    static mut gdt_tss_high: u64;
    #[cfg(northstar_kernel_double_fault_test)]
    fn northstar_trigger_double_fault() -> !;
    #[cfg(northstar_kernel_nmi_test)]
    fn northstar_nmi_test_wait() -> u64;
    #[cfg(northstar_kernel_nmi_test)]
    fn northstar_nmi_test_wait_loop_begin();
    #[cfg(northstar_kernel_nmi_test)]
    fn northstar_nmi_test_wait_loop_end();
    #[cfg(northstar_kernel_machine_check_test)]
    fn northstar_machine_check_test_wait() -> !;
    #[cfg(northstar_kernel_machine_check_test)]
    fn northstar_machine_check_test_wait_loop_begin();
    #[cfg(northstar_kernel_machine_check_test)]
    fn northstar_machine_check_test_wait_loop_end();
    static __kernel_start: u8;
    static __kernel_end: u8;
    static __kernel_text_start: u8;
    static __kernel_text_end: u8;
    static __kernel_rodata_start: u8;
    static __kernel_rodata_end: u8;
    static __kernel_data_start: u8;
    static __kernel_data_end: u8;
    static __kernel_bss_start: u8;
    static __kernel_bss_end: u8;
    static __kernel_boot_stack_bottom: u8;
    static __kernel_boot_stack_top: u8;
    static __northstar_kernel_extable_start: u8;
    static __northstar_kernel_extable_end: u8;
    static northstar_uaccess_fault_site: u8;
    static northstar_uaccess_fault_fixup: u8;
    static mut __pd: [u64; 512];
    static mut __pdpt: [u64; 512];
    static mut __kernel_identity_pts: [[u64; 512]; 2];
    #[cfg(northstar_kernel_wx_test)]
    static northstar_kernel_wx_probe_fault_site: u8;
    #[cfg(northstar_kernel_wx_test)]
    static northstar_kernel_wx_probe_resume: u8;
    #[cfg(northstar_kernel_wx_test)]
    fn northstar_kernel_wx_probe_write(address: u64);
    #[cfg(northstar_kernel_smep_test)]
    static northstar_kernel_smep_probe_resume: u8;
    #[cfg(northstar_kernel_smep_test)]
    fn northstar_kernel_smep_probe_jump(address: u64);
    #[cfg(northstar_kernel_smep_test)]
    fn northstar_kernel_smep_supervisor_return();
    #[cfg(northstar_kernel_smap_test)]
    static northstar_kernel_smap_probe_read_fault_site: u8;
    #[cfg(northstar_kernel_smap_test)]
    static northstar_kernel_smap_probe_read_resume: u8;
    #[cfg(northstar_kernel_smap_test)]
    static northstar_kernel_smap_probe_write_fault_site: u8;
    #[cfg(northstar_kernel_smap_test)]
    static northstar_kernel_smap_probe_write_resume: u8;
    #[cfg(northstar_kernel_smap_test)]
    static northstar_kernel_smap_probe_fault_with_ac_fault_site: u8;
    #[cfg(northstar_kernel_smap_test)]
    static northstar_kernel_smap_probe_fault_with_ac_resume: u8;
    #[cfg(northstar_kernel_smap_test)]
    fn northstar_kernel_smap_probe_read(address: u64) -> u64;
    #[cfg(northstar_kernel_smap_test)]
    fn northstar_kernel_smap_probe_write(address: u64, value: u8);
    #[cfg(northstar_kernel_smap_test)]
    fn northstar_kernel_smap_probe_fault_with_ac(address: u64) -> u64;
    fn northstar_uaccess_copy(
        destination: *mut u8,
        source: *const u8,
        length: usize,
        smap: u64,
    ) -> u64;
    static user_b_image_start: u8;
    static user_b_image_end: u8;
    fn enter_user_frame(frame: *mut TrapFrame) -> !;
    fn kernel_idle_enter(stack_top: u64) -> !;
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

fn configure_smep() -> (bool, bool) {
    let maximum = core::arch::x86_64::__cpuid(0).eax;
    let supported = maximum >= 7 && core::arch::x86_64::__cpuid_count(7, 0).ebx & (1 << 7) != 0;
    let current: u64;
    unsafe { asm!("mov {}, cr4", out(reg) current, options(nomem, nostack, preserves_flags)) };
    let desired = if supported {
        current | CR4_SMEP
    } else {
        current & !CR4_SMEP
    };
    if desired != current {
        unsafe { asm!("mov cr4, {}", in(reg) desired, options(nomem, nostack, preserves_flags)) };
    }
    let observed: u64;
    unsafe { asm!("mov {}, cr4", out(reg) observed, options(nomem, nostack, preserves_flags)) };
    (supported, observed & CR4_SMEP != 0)
}

const IA32_MCG_CAP: u32 = 0x179;
const IA32_MCG_STATUS: u32 = 0x17a;
const IA32_MCG_CTL: u32 = 0x17b;
const IA32_MC0_CTL: u32 = 0x400;
const IA32_MC0_STATUS: u32 = 0x401;
const IA32_MC0_ADDR: u32 = 0x402;
const IA32_MC0_MISC: u32 = 0x403;
const MCG_CAP_CTL_P: u64 = 1 << 8;
const MCG_STATUS_RIPV: u64 = 1 << 0;
const MCG_STATUS_MCIP: u64 = 1 << 2;
const MCI_STATUS_VAL: u64 = 1 << 63;
const MCI_STATUS_UC: u64 = 1 << 61;

#[derive(Clone, Copy)]
struct MachineCheckConfig {
    mce_supported: bool,
    mca_supported: bool,
    mce_enabled: bool,
    bank_count: u8,
    global_control_supported: bool,
}

fn configure_machine_check() -> MachineCheckConfig {
    let features = core::arch::x86_64::__cpuid(1).edx;
    let mce_supported = features & (1 << 7) != 0;
    let mca_supported = features & (1 << 14) != 0;
    let mut bank_count = 0;
    let mut global_control_supported = false;

    // Do not touch MCA MSRs unless both architectural feature bits are present.
    // Install the MCE IDT gate and its IST before enabling any bank reporting.
    if mce_supported && mca_supported {
        let capabilities = read_msr(IA32_MCG_CAP);
        bank_count = (capabilities & 0xff) as u8;
        global_control_supported = capabilities & MCG_CAP_CTL_P != 0;
        if global_control_supported {
            write_msr(IA32_MCG_CTL, u64::MAX);
        }
        for bank in 0..bank_count {
            write_msr(IA32_MC0_CTL + u32::from(bank) * 4, u64::MAX);
        }
    }

    let current: u64;
    unsafe { asm!("mov {}, cr4", out(reg) current, options(nomem, nostack, preserves_flags)) };
    let desired = if mce_supported {
        current | CR4_MCE
    } else {
        current & !CR4_MCE
    };
    if desired != current {
        unsafe { asm!("mov cr4, {}", in(reg) desired, options(nomem, nostack, preserves_flags)) };
    }
    let observed: u64;
    unsafe { asm!("mov {}, cr4", out(reg) observed, options(nomem, nostack, preserves_flags)) };
    MachineCheckConfig {
        mce_supported,
        mca_supported,
        mce_enabled: observed & CR4_MCE != 0,
        bank_count,
        global_control_supported,
    }
}

fn configure_smap() -> (bool, bool) {
    let maximum = core::arch::x86_64::__cpuid(0).eax;
    let supported = maximum >= 7 && core::arch::x86_64::__cpuid_count(7, 0).ebx & (1 << 20) != 0;
    if supported {
        unsafe { asm!("clac", options(nomem, nostack)) };
    } else {
        unsafe {
            asm!(
                "pushfq",
                "pop rax",
                "and rax, -262145",
                "push rax",
                "popfq",
                out("rax") _,
            )
        };
    }
    let current: u64;
    unsafe { asm!("mov {}, cr4", out(reg) current, options(nomem, nostack, preserves_flags)) };
    let desired = if supported {
        current | CR4_SMAP
    } else {
        current & !CR4_SMAP
    };
    if desired != current {
        unsafe { asm!("mov cr4, {}", in(reg) desired, options(nomem, nostack, preserves_flags)) };
    }
    let observed: u64;
    unsafe { asm!("mov {}, cr4", out(reg) observed, options(nomem, nostack, preserves_flags)) };
    let enabled = observed & CR4_SMAP != 0;
    KERNEL_SMAP_ENABLED.store(enabled, Ordering::Relaxed);
    (supported, enabled)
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

#[derive(Clone, Copy)]
#[cfg(not(northstar_e1000_test))]
struct LocalApicSetup {
    base: u64,
    processors: u8,
    madt: acpi::MadtInfo,
    initial_count: Option<u32>,
}

fn read_msr(index: u32) -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") index,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((high as u64) << 32) | low as u64
}

fn write_msr(index: u32, value: u64) {
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") index,
            in("eax") value as u32,
            in("edx") (value >> 32) as u32,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[cfg(not(northstar_e1000_test))]
fn lapic_read(offset: usize) -> u32 {
    let base = unsafe { addr_of!(LAPIC_MMIO_BASE).read() } as *const u32;
    unsafe { read_volatile(base.add(offset / size_of::<u32>())) }
}

#[cfg(not(northstar_e1000_test))]
fn lapic_write(offset: usize, value: u32) {
    let base = unsafe { addr_of!(LAPIC_MMIO_BASE).read() } as *mut u32;
    unsafe { write_volatile(base.add(offset / size_of::<u32>()), value) };
}

#[cfg(not(northstar_e1000_test))]
fn calibrate_lapic_timer_with_pit2() -> Option<u32> {
    let original_port_61 = port_in(0x61);
    port_out(0x61, original_port_61 & !0x03);
    port_out(0x43, 0xb6); // Channel 2, low/high byte, mode 3, binary.
    let pit_divisor = (PIT_INPUT_HZ / PIT_TARGET_HZ) as u16;
    port_out(0x42, pit_divisor as u8);
    port_out(0x42, (pit_divisor >> 8) as u8);
    port_out(0x61, (original_port_61 & !0x02) | 0x01); // Gate on; speaker off.

    lapic_write(LAPIC_DIVIDE_CONFIG_OFFSET, LAPIC_TIMER_DIVIDE_BY_16);
    lapic_write(LAPIC_LVT_TIMER_OFFSET, (1 << 16) | LAPIC_TIMER_VECTOR);
    lapic_write(LAPIC_INITIAL_COUNT_OFFSET, u32::MAX);
    let mut previous_output = port_in(0x61) & 0x20;
    let mut edges = 0usize;
    while edges < PIT2_CALIBRATION_EDGES {
        let mut edge_seen = false;
        for _ in 0..MAX_PIT_EDGE_POLLS {
            let output = port_in(0x61) & 0x20;
            if output != previous_output {
                previous_output = output;
                edges += 1;
                edge_seen = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !edge_seen {
            port_out(0x61, original_port_61);
            return None;
        }
    }
    let elapsed_counts = u32::MAX.wrapping_sub(lapic_read(LAPIC_CURRENT_COUNT_OFFSET));
    port_out(0x61, original_port_61);
    let periods = (PIT2_CALIBRATION_EDGES / 2) as u32;
    let initial_count = elapsed_counts / periods;
    (initial_count != 0).then_some(initial_count)
}

#[cfg(not(northstar_e1000_test))]
fn initialize_local_apic(timer_enabled: bool) -> Result<LocalApicSetup, &'static str> {
    unsafe {
        addr_of_mut!(LAPIC_APIC_ACTIVE).write(false);
        addr_of_mut!(LAPIC_TIMER_ACTIVE).write(false);
    }
    let cpuid = core::arch::x86_64::__cpuid(1);
    if cpuid.edx & (1 << 9) == 0 {
        return Err("cpu_apic_feature_missing");
    }
    let madt = unsafe { acpi::discover_madt() }.map_err(acpi::Error::as_str)?;
    if !map_pci_mmio(madt.local_apic_address, 4096) {
        return Err("lapic_mmio_mapping_failed");
    }

    let apic_address_mask = 0x0000_000f_ffff_f000u64;
    let mut apic_base = read_msr(LAPIC_BASE_MSR);
    if apic_base & (1 << 10) != 0 {
        return Err("x2apic_mode_active");
    }
    apic_base = (apic_base & !apic_address_mask) | madt.local_apic_address | (1 << 11);
    write_msr(LAPIC_BASE_MSR, apic_base);
    let verified_base = read_msr(LAPIC_BASE_MSR);
    if verified_base & (1 << 11) == 0
        || verified_base & (1 << 10) != 0
        || verified_base & apic_address_mask != madt.local_apic_address
    {
        return Err("lapic_base_msr_rejected");
    }
    unsafe { addr_of_mut!(LAPIC_MMIO_BASE).write(madt.local_apic_address) };

    lapic_write(0x080, 0); // Accept all external vectors at the local APIC.
    lapic_write(LAPIC_SVR_OFFSET, (1 << 8) | LAPIC_SPURIOUS_VECTOR);
    lapic_write(LAPIC_LVT_TIMER_OFFSET, (1 << 16) | LAPIC_TIMER_VECTOR);
    let initial_count = if timer_enabled {
        let Some(initial_count) = calibrate_lapic_timer_with_pit2() else {
            return Err("pit2_calibration_timeout");
        };
        lapic_write(LAPIC_EOI_OFFSET, 0);
        lapic_write(
            LAPIC_LVT_TIMER_OFFSET,
            (1 << 17) | LAPIC_TIMER_VECTOR, // Unmasked periodic mode at the calibrated rate.
        );
        lapic_write(LAPIC_INITIAL_COUNT_OFFSET, initial_count);
        unsafe { addr_of_mut!(LAPIC_TIMER_ACTIVE).write(true) };
        Some(initial_count)
    } else {
        None
    };
    unsafe { addr_of_mut!(LAPIC_APIC_ACTIVE).write(true) };
    Ok(LocalApicSetup {
        base: madt.local_apic_address,
        processors: madt.enabled_processors,
        madt,
        initial_count,
    })
}

#[cfg(not(northstar_e1000_test))]
fn configured_ioapic_irq_mask(records: &[IoApicRouteRecord; 2]) -> u16 {
    records.iter().fold(0u16, |mask, record| {
        if record.active && record.irq < 16 {
            mask | (1u16 << record.irq)
        } else {
            mask
        }
    })
}

/// Disable routes left by an earlier call before the legacy PIC is reconfigured.
/// An entry that cannot be read back as masked remains recorded so its PIC line
/// is never opened as a duplicate path.
#[cfg(not(northstar_e1000_test))]
fn disable_configured_ioapic_routes() -> u16 {
    let mut records = unsafe { addr_of!(IOAPIC_ROUTE_RECORDS).read() };
    for record in &mut records {
        if !record.active || !map_pci_mmio(record.address, 4096) {
            continue;
        }
        let mut registers = ioapic::MmioRegisters::new(record.address);
        if ioapic::mask_pin(&mut registers, record.pin).is_ok() {
            *record = IoApicRouteRecord::EMPTY;
        }
    }
    let active = configured_ioapic_irq_mask(&records);
    unsafe {
        addr_of_mut!(IOAPIC_ROUTE_RECORDS).write(records);
        addr_of_mut!(IOAPIC_ROUTED_IRQS).write(active);
    }
    active
}

#[cfg(not(northstar_e1000_test))]
fn initialize_ioapic_legacy_routes(
    madt: acpi::MadtInfo,
    keyboard_enabled: bool,
    ata_enabled: bool,
) -> Result<u16, &'static str> {
    #[derive(Clone, Copy)]
    struct Controller {
        info: acpi::IoApicInfo,
        entry_count: u16,
        gsi_end: u32,
    }
    let mut controllers: [Option<Controller>; 8] = [None; 8];
    for (index, info) in madt.io_apic_records[..madt.io_apics as usize]
        .iter()
        .copied()
        .enumerate()
    {
        if !map_pci_mmio(info.address, 4096) {
            return Err("ioapic_mmio_mapping_failed");
        }
        let mut registers = ioapic::MmioRegisters::new(info.address);
        if ioapic::read_id(&mut registers) != info.id {
            return Err("ioapic_id_mismatch");
        }
        let entry_count = ioapic::redirection_count(ioapic::read_version(&mut registers))
            .ok_or("ioapic_version_unsupported")?;
        let gsi_end = info
            .gsi_base
            .checked_add(u32::from(entry_count))
            .ok_or("ioapic_gsi_range_overflow")?;
        for previous in controllers[..index].iter().flatten() {
            if info.gsi_base < previous.gsi_end && previous.info.gsi_base < gsi_end {
                return Err("ioapic_gsi_ranges_overlap");
            }
        }
        controllers[index] = Some(Controller {
            info,
            entry_count,
            gsi_end,
        });
    }

    let mut requested = [None; 2];
    let mut requested_count = 0usize;
    if keyboard_enabled {
        requested[requested_count] = Some((1u8, IDT_KEYBOARD_VECTOR as u8));
        requested_count += 1;
    }
    if ata_enabled {
        requested[requested_count] = Some((14u8, 46u8));
        requested_count += 1;
    }
    if requested_count == 0 {
        return Ok(0);
    }

    let destination_apic_id = (lapic_read(0x020) >> 24) as u8;
    let mut routes = [IoApicRouteRecord::EMPTY; 2];
    for (index, request) in requested[..requested_count].iter().flatten().enumerate() {
        let (irq, vector) = *request;
        let isa_route = madt.isa_route(irq).ok_or("ioapic_isa_source_unsupported")?;
        let controller = controllers[..madt.io_apics as usize]
            .iter()
            .flatten()
            .find(|controller| {
                controller.info.gsi_base <= isa_route.gsi && isa_route.gsi < controller.gsi_end
            })
            .ok_or("ioapic_gsi_not_covered")?;
        let pin = ioapic::pin_for_gsi(
            isa_route.gsi,
            controller.info.gsi_base,
            controller.entry_count,
        )
        .ok_or("ioapic_pin_out_of_range")?;
        if routes[..index]
            .iter()
            .any(|previous| previous.address == controller.info.address && previous.pin == pin)
        {
            return Err("ioapic_isa_routes_conflict");
        }
        routes[index] = IoApicRouteRecord {
            active: true,
            irq,
            vector,
            id: controller.info.id,
            pin,
            gsi: isa_route.gsi,
            address: controller.info.address,
            active_low: isa_route.active_low,
            level_triggered: isa_route.level_triggered,
        };
    }

    for index in 0..requested_count {
        let route = routes[index];
        let mut registers = ioapic::MmioRegisters::new(route.address);
        let result = ioapic::program_route(
            &mut registers,
            route.pin,
            ioapic::RouteConfig {
                vector: route.vector,
                destination_apic_id,
                active_low: route.active_low,
                level_triggered: route.level_triggered,
            },
        );
        if result.is_err() {
            let mut unsafe_routes = [IoApicRouteRecord::EMPTY; 2];
            for (rollback_index, rollback) in routes[..=index].iter().enumerate() {
                if !rollback.active {
                    continue;
                }
                let mut registers = ioapic::MmioRegisters::new(rollback.address);
                if ioapic::mask_pin(&mut registers, rollback.pin).is_err() {
                    unsafe_routes[rollback_index] = *rollback;
                }
            }
            let unsafe_irq_mask = configured_ioapic_irq_mask(&unsafe_routes);
            if unsafe_irq_mask != 0 {
                unsafe {
                    addr_of_mut!(IOAPIC_ROUTE_RECORDS).write(unsafe_routes);
                    addr_of_mut!(IOAPIC_ROUTED_IRQS).write(unsafe_irq_mask);
                }
                return Err("ioapic_route_could_not_be_masked");
            }
            return Err("ioapic_route_readback_failed");
        }
    }

    let active = configured_ioapic_irq_mask(&routes);
    unsafe {
        addr_of_mut!(IOAPIC_ROUTE_RECORDS).write(routes);
        addr_of_mut!(IOAPIC_ROUTED_IRQS).write(active);
    }
    Ok(active)
}

fn initialize_pic_pit(
    timer_enabled: bool,
    keyboard_enabled: bool,
    nic_irq: Option<u8>,
    ata_irq_enabled: bool,
) {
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

    #[cfg(not(northstar_e1000_test))]
    let mut active_ioapic_routes = disable_configured_ioapic_routes();
    #[cfg(northstar_e1000_test)]
    let active_ioapic_routes = 0u16;

    // PIT channel 0 remains the explicit legacy fallback. Channel 2 is used
    // independently to calibrate a local APIC timer when ACPI MADT is present.
    let divisor = (PIT_INPUT_HZ / PIT_TARGET_HZ) as u16;
    port_out(0x43, 0x36);
    port_out(0x40, divisor as u8);
    port_out(0x40, (divisor >> 8) as u8);

    #[cfg(not(northstar_e1000_test))]
    let request_ioapic = cfg!(northstar_ioapic_legacy_routes)
        && !timer_enabled
        && nic_irq.map_or(true, |irq| {
            (!keyboard_enabled || irq != 1) && (!ata_irq_enabled || irq != 14)
        })
        && (keyboard_enabled || ata_irq_enabled);

    #[cfg(all(
        not(northstar_e1000_test),
        northstar_serial_shell,
        not(northstar_serial_console)
    ))]
    let xhci_needs_local_apic = xhci::is_initialized();
    #[cfg(all(
        not(northstar_e1000_test),
        any(not(northstar_serial_shell), northstar_serial_console)
    ))]
    let xhci_needs_local_apic = false;

    #[cfg(not(northstar_e1000_test))]
    let mut apic_setup = None;
    #[cfg(not(northstar_e1000_test))]
    let lapic_timer = if timer_enabled || request_ioapic || xhci_needs_local_apic {
        match initialize_local_apic(timer_enabled) {
            Ok(calibration) => {
                let timer_active = calibration.initial_count.is_some();
                if timer_active {
                    serial_write(b"NORTHSTAR_APIC_TIMER_READY base=");
                    serial_write_hex(calibration.base);
                    serial_write(b" processors=");
                    serial_write_u32(calibration.processors as u32);
                    serial_write(b" io_apics=");
                    serial_write_u32(calibration.madt.io_apics as u32);
                    serial_write(b" pit2_count=");
                    serial_write_u32(calibration.initial_count.unwrap_or(0));
                    serial_write(b" divider=16\r\n");
                } else {
                    serial_write(b"NORTHSTAR_LOCAL_APIC_READY base=");
                    serial_write_hex(calibration.base);
                    serial_write(b" io_apics=");
                    serial_write_u32(calibration.madt.io_apics as u32);
                    serial_write(b" pcat_compat=");
                    serial_write_u32(calibration.madt.pcat_compat as u32);
                    serial_write(b" external_timer=masked\r\n");
                }
                apic_setup = Some(calibration);
                timer_active
            }
            Err(reason) => {
                serial_write(if timer_enabled {
                    &b"NORTHSTAR_APIC_TIMER_UNAVAILABLE reason="[..]
                } else {
                    &b"NORTHSTAR_LOCAL_APIC_UNAVAILABLE reason="[..]
                });
                serial_write(reason.as_bytes());
                serial_write(if timer_enabled {
                    &b" fallback=pic_irq0\r\n"[..]
                } else {
                    &b" fallback=pic_devices\r\n"[..]
                });
                false
            }
        }
    } else {
        unsafe {
            addr_of_mut!(LAPIC_APIC_ACTIVE).write(false);
            addr_of_mut!(LAPIC_TIMER_ACTIVE).write(false);
        }
        false
    };
    #[cfg(northstar_e1000_test)]
    let lapic_timer = {
        // The dedicated e1000 IRQ harness masks all timer sources and does not
        // include timekeeping coverage; omit APIC setup to preserve its BIOS
        // staging-window headroom.
        unsafe { addr_of_mut!(LAPIC_TIMER_ACTIVE).write(false) };
        false
    };

    #[cfg(not(northstar_e1000_test))]
    if request_ioapic && active_ioapic_routes == 0 {
        if let Some(setup) = apic_setup {
            if setup.madt.pcat_compat {
                match initialize_ioapic_legacy_routes(
                    setup.madt,
                    keyboard_enabled
                        && cfg!(all(northstar_serial_shell, not(northstar_serial_console))),
                    ata_irq_enabled,
                ) {
                    Ok(routes) => active_ioapic_routes = routes,
                    Err(reason) => {
                        serial_write(b"NORTHSTAR_IOAPIC_LEGACY_UNAVAILABLE reason=");
                        serial_write(reason.as_bytes());
                        serial_write(b" fallback=pic\r\n");
                        active_ioapic_routes = unsafe { addr_of!(IOAPIC_ROUTED_IRQS).read() };
                    }
                }
            } else {
                serial_write(b"NORTHSTAR_IOAPIC_LEGACY_UNAVAILABLE reason=pcat_compat_absent fallback=pic\r\n");
            }
        }
    }
    #[cfg(not(northstar_e1000_test))]
    unsafe {
        addr_of_mut!(IOAPIC_ROUTED_IRQS).write(active_ioapic_routes)
    };

    // Keep test IRQ policy intact while enabling only explicitly requested devices.
    let mut master_mask = 0xffu8;
    let mut slave_mask = 0xffu8;
    if timer_enabled && !lapic_timer {
        master_mask &= !0x01;
    }
    #[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
    let keyboard_ready = keyboard_enabled && initialize_ps2_keyboard();
    #[cfg(not(all(northstar_serial_shell, not(northstar_serial_console))))]
    let keyboard_ready = false;
    let keyboard_ioapic = active_ioapic_routes & (1 << 1) != 0;
    let ata_ioapic = active_ioapic_routes & (1 << 14) != 0;
    if keyboard_ready && !keyboard_ioapic {
        master_mask &= !0x02;
    }
    if let Some(irq) = nic_irq.filter(|irq| (3..=15).contains(irq)) {
        if irq < 8 {
            master_mask &= !(1 << irq);
        } else {
            slave_mask &= !(1 << (irq - 8));
            master_mask &= !(1 << 2);
        }
    }
    if ata_irq_enabled && !ata_ioapic {
        // The ATA transaction guard unmasks IRQ14 only while a command owns
        // the controller; keep the idle PIC line masked.
        master_mask &= !(1 << 2); // Prepare the master PIC cascade for ATA IRQ14.
    }
    port_out(0x21, master_mask);
    port_out(0xa1, slave_mask);
    ata_pio::set_ioapic_route_enabled(ata_ioapic);
    if ata_irq_enabled {
        #[cfg(not(northstar_e1000_test))]
        if ata_ioapic {
            let routes = unsafe { addr_of!(IOAPIC_ROUTE_RECORDS).read() };
            if let Some(route) = routes.iter().find(|route| route.active && route.irq == 14) {
                serial_write(b"NORTHSTAR_ATA_IRQ_ROUTE_READY irq=14 source=isa gsi=");
                serial_write_u32(route.gsi);
                serial_write(b" ioapic_id=");
                serial_write_u32(route.id as u32);
                serial_write(b" pin=");
                serial_write_u32(route.pin as u32);
                serial_write(b" vector=46 controller=ioapic polarity=");
                serial_write(if route.active_low { b"low" } else { b"high" });
                serial_write(b" trigger=");
                serial_write(if route.level_triggered {
                    b"level\r\n"
                } else {
                    b"edge\r\n"
                });
            } else {
                serial_write(b"NORTHSTAR_ATA_IRQ_ROUTE_READY irq=14 vector=46 pic=8259\r\n");
            }
        } else {
            serial_write(b"NORTHSTAR_ATA_IRQ_ROUTE_READY irq=14 vector=46 pic=8259\r\n");
        }
        #[cfg(northstar_e1000_test)]
        serial_write(b"NORTHSTAR_ATA_IRQ_ROUTE_READY irq=14 vector=46 pic=8259\r\n");
    }
    if timer_enabled {
        if lapic_timer {
            serial_write(
                b"NORTHSTAR_TIMER_READY hz=100 vector=32 source=local_apic calibration=pit2\r\n",
            );
        } else {
            serial_write(b"NORTHSTAR_TIMER_READY hz=100 vector=32 source=pic_irq0\r\n");
        }
    } else {
        serial_write(b"NORTHSTAR_TIMER_MASKED reason=deterministic_ipc_block\r\n");
    }
    if keyboard_ready {
        serial_write(b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=640\r\n");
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
        os_network::service_once();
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
            0x20..=0x7e | 0x80..=0xff => {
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

    os_network::service_once();
    // The syscall gate has IF clear: the IRQ producer cannot race this bounded
    // consumer, and the call returns to CPL3 whenever no complete line exists.
    let queue = unsafe { &mut *addr_of_mut!(KEYBOARD_QUEUE) };
    let mut usb_bytes = [0u8; 8];
    let usb_count = xhci::poll(&mut usb_bytes);
    if let Some(report) = xhci::take_disconnect_report() {
        serial_write(b"NORTHSTAR_XHCI_DEVICE_DISCONNECTED port=");
        serial_write_u32(report.port as u32);
        serial_write(b" source=port_status halted=");
        serial_write_u32(u32::from(report.halted));
        serial_write(b" bus_master=");
        if report.bus_master_disabled {
            serial_write(b"0");
        } else {
            serial_write(b"retained");
        }
        serial_write(b" dma=retained\r\n");
    }
    if let Some(report) = xhci::take_reconnect_report() {
        serial_write(b"NORTHSTAR_XHCI_KEYBOARD_RECONNECTED port=");
        serial_write_u32(report.port as u32);
        serial_write(b" slot=");
        serial_write_u32(report.slot as u32);
        serial_write(b" endpoint=");
        serial_write_u32(report.endpoint as u32);
        serial_write(b" transport=polling interrupts=off dma=static\r\n");
        unsafe { addr_of_mut!(KEYBOARD_INPUT_REPORTED).write(false) };
    }
    if let Some(issue) = xhci::take_reconnect_issue() {
        serial_write(b"NORTHSTAR_XHCI_RECONNECT_RETRY port=");
        serial_write_u32(issue.port as u32);
        serial_write(b" reason=");
        serial_write(issue.reason);
        serial_write(b"\r\n");
    }
    if usb_count != 0 {
        for byte in &usb_bytes[..usb_count] {
            queue.push(*byte);
        }
        unsafe { addr_of_mut!(KEYBOARD_INPUT_SOURCE).write(KEYBOARD_SOURCE_XHCI) };
    }
    let editor = unsafe { &mut *addr_of_mut!(TTY_LINE_EDITOR) };
    if !queue.is_empty() && !unsafe { addr_of!(KEYBOARD_INPUT_REPORTED).read() } {
        match unsafe { addr_of!(KEYBOARD_INPUT_SOURCE).read() } {
            KEYBOARD_SOURCE_XHCI_MSI => {
                let stats = xhci::interrupt_stats();
                serial_write(b"NORTHSTAR_KEYBOARD_INPUT_SOURCE source=xhci_msi handler=");
                serial_write_u32(stats.handlers);
                serial_write(b" events=");
                serial_write_u32(stats.events);
                serial_write(b" lapic_eoi=");
                serial_write_u32(unsafe { addr_of!(XHCI_MSI_EOI_COUNT).read() });
                serial_write(b" queue=bounded\r\n");
            }
            KEYBOARD_SOURCE_XHCI => {
                serial_write(
                    b"NORTHSTAR_KEYBOARD_INPUT_SOURCE source=xhci irq1=0 queue=bounded\r\n",
                );
            }
            _ => serial_write(b"NORTHSTAR_KEYBOARD_INPUT_SOURCE irq1=1 queue=bounded\r\n"),
        }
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
        KernelError::IpcQueueFull => ABI_IPC_QUEUE_FULL,
        KernelError::TaskTableFull
        | KernelError::PrincipalTableFull
        | KernelError::IdentifierExhausted => ABI_INVALID_STATE,
    }
}

fn task_id_from_raw(kernel: &Kernel, raw_id: u32) -> Option<TaskId> {
    kernel.lookup_task_id(raw_id)
}

fn runtime_task(index: usize) -> RuntimeTask {
    unsafe {
        addr_of!(RUNTIME_TASKS)
            .cast::<RuntimeTask>()
            .add(index)
            .read()
    }
}
fn cr3_for_task(index: usize) -> u64 {
    runtime_task(index).cr3
}
fn kernel_stack_for_task(index: usize) -> u64 {
    runtime_task(index).kernel_stack_top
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

#[cfg(northstar_kernel_nmi_test)]
fn nmi_ist_test_fail(reason: &[u8]) -> ! {
    serial_write(b"NORTHSTAR_NMI_IST_FAIL reason=");
    serial_write(reason);
    serial_write(b"\r\n");
    exit_qemu(0x11)
}

#[cfg(northstar_kernel_nmi_test)]
fn run_nmi_ist_test() -> ! {
    const NMI_STACK_CANARY: u64 = 0x4e4d_4953_5443_414e;
    const NMI_IF_MASK: u64 = 1 << 9;
    const NMI_HARDWARE_FRAME_BYTES: u64 = 5 * size_of::<u64>() as u64;

    let nmi_stack_start = unsafe { addr_of!(NMI_STACK.0) as u64 };
    let nmi_stack_end = nmi_stack_start + PAGE_SIZE as u64;
    let double_fault_stack_start = unsafe { addr_of!(DOUBLE_FAULT_STACK.0) as u64 };
    let double_fault_stack_end = double_fault_stack_start + PAGE_SIZE as u64;
    let double_fault_stack_top = double_fault_stack_end;
    let nmi_stack_top = nmi_stack_end;

    if nmi_stack_start & (PAGE_SIZE as u64 - 1) != 0
        || double_fault_stack_start & (PAGE_SIZE as u64 - 1) != 0
        || nmi_stack_start < double_fault_stack_end && double_fault_stack_start < nmi_stack_end
    {
        nmi_ist_test_fail(b"stack_layout");
    }

    unsafe {
        addr_of_mut!(NMI_STACK.0)
            .cast::<u64>()
            .write_volatile(NMI_STACK_CANARY);
        addr_of_mut!(NORTHSTAR_NMI_ENTRY_COUNT).write_volatile(0);
        addr_of_mut!(NORTHSTAR_NMI_LAST_FRAME_RSP).write_volatile(0);
        addr_of_mut!(NORTHSTAR_NMI_TEST_EXPECTED_RSP).write_volatile(0);
    }

    let tss_bytes = unsafe { addr_of!(TSS_BYTES.0).cast::<u8>() };
    let tss_rsp0_before = unsafe { tss_bytes.add(4).cast::<u64>().read_unaligned() };
    let tss_ist1 = unsafe { tss_bytes.add(36).cast::<u64>().read_unaligned() };
    let tss_ist2 = unsafe { tss_bytes.add(44).cast::<u64>().read_unaligned() };
    let nmi_gate = unsafe {
        addr_of!(IDT)
            .cast::<IdtEntry>()
            .add(IDT_NMI_VECTOR as usize)
            .read_unaligned()
    };
    let nmi_gate_handler = (nmi_gate.offset_low as u64)
        | ((nmi_gate.offset_middle as u64) << 16)
        | ((nmi_gate.offset_high as u64) << 32);
    let expected_nmi_handler = unsafe {
        addr_of!(isr_stub_table)
            .cast::<u64>()
            .add(IDT_NMI_VECTOR as usize)
            .read()
    };

    if tss_ist1 != double_fault_stack_top
        || tss_ist2 != nmi_stack_top
        || nmi_gate.ist != 2
        || nmi_gate.selector != KERNEL_CODE_SELECTOR
        || nmi_gate.attributes != 0x8e
        || nmi_gate_handler != expected_nmi_handler
    {
        nmi_ist_test_fail(b"tss_or_idt_configuration");
    }

    serial_write(b"NORTHSTAR_NMI_IST_TEST_READY vector=2 ist=2 vcpu=1\r\n");
    let wait_result = unsafe { northstar_nmi_test_wait() };
    if wait_result != 0 {
        nmi_ist_test_fail(b"register_or_rsp_restore");
    }

    let entry_count = unsafe { addr_of!(NORTHSTAR_NMI_ENTRY_COUNT).read_volatile() };
    let frame_start = unsafe { addr_of!(NORTHSTAR_NMI_LAST_FRAME_RSP).read_volatile() };
    let expected_rsp = unsafe { addr_of!(NORTHSTAR_NMI_TEST_EXPECTED_RSP).read_volatile() };
    let tss_rsp0_after = unsafe { tss_bytes.add(4).cast::<u64>().read_unaligned() };
    let canary = unsafe { addr_of!(NMI_STACK.0).cast::<u64>().read_volatile() };
    if entry_count != 1 {
        nmi_ist_test_fail(b"entry_count");
    }
    if tss_rsp0_before == 0 || tss_rsp0_after != tss_rsp0_before {
        nmi_ist_test_fail(b"rsp0_changed");
    }
    if canary != NMI_STACK_CANARY {
        nmi_ist_test_fail(b"ist2_lower_canary");
    }
    let frame_end = match frame_start.checked_add(NMI_HARDWARE_FRAME_BYTES) {
        Some(end) => end,
        None => nmi_ist_test_fail(b"frame_address_overflow"),
    };
    if frame_start < nmi_stack_start || frame_end > nmi_stack_end {
        nmi_ist_test_fail(b"frame_outside_ist2");
    }

    let frame = frame_start as *const u64;
    let (rip, cs, rflags, interrupted_rsp, ss) = unsafe {
        (
            frame.read_unaligned(),
            frame.add(1).read_unaligned(),
            frame.add(2).read_unaligned(),
            frame.add(3).read_unaligned(),
            frame.add(4).read_unaligned(),
        )
    };
    let loop_begin = northstar_nmi_test_wait_loop_begin as *const () as u64;
    let loop_end = northstar_nmi_test_wait_loop_end as *const () as u64;
    if !(loop_begin..loop_end).contains(&rip)
        || cs != KERNEL_CODE_SELECTOR as u64
        || ss != 0x10
        || rflags & NMI_IF_MASK != 0
        || interrupted_rsp != expected_rsp
    {
        nmi_ist_test_fail(b"hardware_frame_or_interrupted_context");
    }

    serial_write(
        b"NORTHSTAR_NMI_IST_OK vector=2 ist=2 frame_on_ist2=1 hardware_error_code=none if=0 registers_restored=1 count=1 bytes=40 rsp0_unchanged=1\r\n",
    );
    exit_qemu(0x10)
}

#[unsafe(no_mangle)]
extern "C" fn machine_check_dispatch(frame_ptr: *const MachineCheckFrame) -> ! {
    #[cfg(northstar_kernel_machine_check_test)]
    machine_check_ist_test_dispatch(frame_ptr);

    #[cfg(not(northstar_kernel_machine_check_test))]
    {
        let _ = frame_ptr;
        loop {
            unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
        }
    }
}

#[cfg(northstar_kernel_machine_check_test)]
const MACHINE_CHECK_STACK_CANARY: u64 = 0x4d43_4533_4953_5433;
#[cfg(northstar_kernel_machine_check_test)]
const MACHINE_CHECK_TEST_STATUS: u64 = MCI_STATUS_VAL | MCI_STATUS_UC;
#[cfg(northstar_kernel_machine_check_test)]
const MACHINE_CHECK_TEST_MCG_STATUS: u64 = MCG_STATUS_RIPV | MCG_STATUS_MCIP;
#[cfg(northstar_kernel_machine_check_test)]
const MACHINE_CHECK_TEST_ADDR: u64 = 0x1234_5000;

#[cfg(northstar_kernel_machine_check_test)]
fn machine_check_ist_test_fail(reason: &[u8]) -> ! {
    serial_write(b"NORTHSTAR_MACHINE_CHECK_IST_FAIL reason=");
    serial_write(reason);
    serial_write(b"\r\n");
    exit_qemu(0x11)
}

#[cfg(northstar_kernel_machine_check_test)]
fn run_machine_check_ist_test() -> ! {
    let stack_start = unsafe { addr_of!(MACHINE_CHECK_STACK.0) as u64 };
    let stack_end = stack_start + PAGE_SIZE as u64;
    let double_fault_start = unsafe { addr_of!(DOUBLE_FAULT_STACK.0) as u64 };
    let double_fault_end = double_fault_start + PAGE_SIZE as u64;
    let nmi_start = unsafe { addr_of!(NMI_STACK.0) as u64 };
    let nmi_end = nmi_start + PAGE_SIZE as u64;
    if stack_start & (PAGE_SIZE as u64 - 1) != 0
        || (stack_start < double_fault_end && double_fault_start < stack_end)
        || (stack_start < nmi_end && nmi_start < stack_end)
    {
        machine_check_ist_test_fail(b"stack_layout");
    }
    unsafe {
        addr_of_mut!(MACHINE_CHECK_STACK.0)
            .cast::<u64>()
            .write_volatile(MACHINE_CHECK_STACK_CANARY);
    }

    let tss = unsafe { addr_of!(TSS_BYTES.0).cast::<u8>() };
    let rsp0 = unsafe { tss.add(4).cast::<u64>().read_unaligned() };
    let tss_ist1 = unsafe { tss.add(36).cast::<u64>().read_unaligned() };
    let tss_ist2 = unsafe { tss.add(44).cast::<u64>().read_unaligned() };
    let tss_ist3 = unsafe { tss.add(52).cast::<u64>().read_unaligned() };
    let gate = unsafe {
        addr_of!(IDT)
            .cast::<IdtEntry>()
            .add(IDT_MACHINE_CHECK_VECTOR as usize)
            .read_unaligned()
    };
    let gate_handler = (gate.offset_low as u64)
        | ((gate.offset_middle as u64) << 16)
        | ((gate.offset_high as u64) << 32);
    let expected_handler = unsafe {
        addr_of!(isr_stub_table)
            .cast::<u64>()
            .add(IDT_MACHINE_CHECK_VECTOR as usize)
            .read()
    };
    let cpuid_features = core::arch::x86_64::__cpuid(1).edx;
    let mcg_cap = read_msr(IA32_MCG_CAP);
    let mcg_status = read_msr(IA32_MCG_STATUS);
    let mc0_status = read_msr(IA32_MC0_STATUS);
    let cr4: u64;
    unsafe { asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags)) };
    let mce_supported = cpuid_features & (1 << 7) != 0;
    let mca_supported = cpuid_features & (1 << 14) != 0;
    let bank_count = (mcg_cap & 0xff) as u8;
    let global_control_supported = mcg_cap & MCG_CAP_CTL_P != 0;
    let global_control_enabled = global_control_supported && read_msr(IA32_MCG_CTL) == u64::MAX;
    let bank0_control_enabled = read_msr(IA32_MC0_CTL) == u64::MAX;

    if rsp0 == 0
        || tss_ist1 != double_fault_end
        || tss_ist2 != nmi_end
        || tss_ist3 != stack_end
        || gate.ist != 3
        || gate.selector != KERNEL_CODE_SELECTOR
        || gate.attributes != 0x8e
        || gate_handler != expected_handler
        || !mce_supported
        || !mca_supported
        || cr4 & CR4_MCE == 0
        || bank_count == 0
        || !global_control_enabled
        || !bank0_control_enabled
        || mcg_status & MCG_STATUS_MCIP != 0
        || mc0_status != 0
    {
        machine_check_ist_test_fail(b"pre_injection_configuration");
    }
    unsafe {
        addr_of_mut!(NORTHSTAR_MCE_TEST_RSP0_BEFORE).write_volatile(rsp0);
    }

    serial_write(b"NORTHSTAR_MACHINE_CHECK_IST_TEST_READY vector=18 ist=3 vcpu=1\r\n");
    unsafe { northstar_machine_check_test_wait() }
}

#[cfg(northstar_kernel_machine_check_test)]
fn machine_check_ist_test_dispatch(frame_ptr: *const MachineCheckFrame) -> ! {
    if frame_ptr.is_null() {
        machine_check_ist_test_fail(b"null_frame");
    }
    let frame = unsafe { &*frame_ptr };
    let frame_start = frame_ptr as u64;
    let frame_end = match frame_start.checked_add(size_of::<MachineCheckFrame>() as u64) {
        Some(end) => end,
        None => machine_check_ist_test_fail(b"frame_address_overflow"),
    };
    let stack_start = unsafe { addr_of!(MACHINE_CHECK_STACK.0) as u64 };
    let stack_end = stack_start + PAGE_SIZE as u64;
    let canary = unsafe {
        addr_of!(MACHINE_CHECK_STACK.0)
            .cast::<u64>()
            .read_volatile()
    };
    let loop_begin = northstar_machine_check_test_wait_loop_begin as *const () as u64;
    let loop_end = northstar_machine_check_test_wait_loop_end as *const () as u64;
    let tss = unsafe { addr_of!(TSS_BYTES.0).cast::<u8>() };
    let rsp0_before = unsafe { addr_of!(NORTHSTAR_MCE_TEST_RSP0_BEFORE).read_volatile() };
    let rsp0_after = unsafe { tss.add(4).cast::<u64>().read_unaligned() };
    let expected_rsp = unsafe { addr_of!(NORTHSTAR_MCE_TEST_EXPECTED_RSP).read_volatile() };
    let expected_rflags = unsafe { addr_of!(NORTHSTAR_MCE_TEST_EXPECTED_RFLAGS).read_volatile() };
    let mcg_cap = read_msr(IA32_MCG_CAP);
    let mcg_status = read_msr(IA32_MCG_STATUS);
    let mc0_status = read_msr(IA32_MC0_STATUS);
    let mc0_addr = read_msr(IA32_MC0_ADDR);
    let mc0_misc = read_msr(IA32_MC0_MISC);
    let cr4: u64;
    unsafe { asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags)) };

    if frame.vector != IDT_MACHINE_CHECK_VECTOR || frame.synthetic_error_code != 0 {
        machine_check_ist_test_fail(b"frame_vector_or_synthetic_error");
    }
    if frame_start < stack_start || frame_end > stack_end {
        machine_check_ist_test_fail(b"frame_outside_ist3");
    }
    if !(loop_begin..loop_end).contains(&frame.rip) {
        machine_check_ist_test_fail(b"frame_rip_outside_wait_loop");
    }
    if frame.cs != KERNEL_CODE_SELECTOR as u64 || frame.ss != 0x10 {
        machine_check_ist_test_fail(b"frame_selectors");
    }
    if frame.rflags != expected_rflags {
        serial_write(b"NORTHSTAR_MACHINE_CHECK_TEST_RFLAGS actual=");
        serial_write_hex(frame.rflags);
        serial_write(b" expected=");
        serial_write_hex(expected_rflags);
        serial_write(b"\r\n");
        machine_check_ist_test_fail(b"frame_rflags");
    }
    if frame.rsp != expected_rsp
        || expected_rsp == 0
        || (stack_start..stack_end).contains(&expected_rsp)
    {
        serial_write(b"NORTHSTAR_MACHINE_CHECK_TEST_RSP actual=");
        serial_write_hex(frame.rsp);
        serial_write(b" expected=");
        serial_write_hex(expected_rsp);
        serial_write(b"\r\n");
        machine_check_ist_test_fail(b"frame_rsp");
    }
    if rsp0_before == 0 || rsp0_after != rsp0_before {
        machine_check_ist_test_fail(b"rsp0_changed");
    }
    if canary != MACHINE_CHECK_STACK_CANARY {
        machine_check_ist_test_fail(b"ist3_canary");
    }
    if mcg_cap & 0xff == 0
        || mcg_status != MACHINE_CHECK_TEST_MCG_STATUS
        || mc0_status != MACHINE_CHECK_TEST_STATUS
        || mc0_addr != MACHINE_CHECK_TEST_ADDR
        || mc0_misc != 0
    {
        serial_write(b"NORTHSTAR_MACHINE_CHECK_TEST_MCA mcg_status=");
        serial_write_hex(mcg_status);
        serial_write(b" mc0_status=");
        serial_write_hex(mc0_status);
        serial_write(b" mc0_addr=");
        serial_write_hex(mc0_addr);
        serial_write(b" mc0_misc=");
        serial_write_hex(mc0_misc);
        serial_write(b"\r\n");
        machine_check_ist_test_fail(b"mca_status");
    }
    if cr4 & CR4_MCE == 0 {
        machine_check_ist_test_fail(b"cr4_mce_disabled");
    }

    serial_write(
        b"NORTHSTAR_MACHINE_CHECK_IST_OK vector=18 ist=3 frame_on_ist3=1 hardware_error_code=none synthetic_error=0 mcg_mcip=1 mc0_val_uc=1 mc0_addr=0x12345000 mc0_misc=0 cr4_mce=1 rsp0_unchanged=1 bytes=56\r\n",
    );
    exit_qemu(0x10)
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

fn apply_identity_permission_range(
    pt: *mut u64,
    window_base: u64,
    start: u64,
    end: u64,
    writable: bool,
    executable: bool,
) -> bool {
    let page_size = PAGE_SIZE as u64;
    if start > end || start & (page_size - 1) != 0 || end & (page_size - 1) != 0 {
        return false;
    }
    let window_end = window_base + KERNEL_IDENTITY_WINDOW_SIZE;
    if start >= window_end || end <= window_base {
        return true;
    }
    let range_start = start.max(window_base);
    let range_end = end.min(window_end);
    if range_start & (page_size - 1) != 0 || range_end & (page_size - 1) != 0 {
        return false;
    }
    let mut address = range_start;
    while address < range_end {
        let index = ((address - window_base) / page_size) as usize;
        let Some(entry) = supervisor_leaf_entry(address, writable, executable, true) else {
            return false;
        };
        unsafe { pt.add(index).write(entry) };
        address += page_size;
    }
    true
}

/// Split only 2 MiB identity windows containing the kernel image or boot stack.
/// Other first-GiB mappings and the independent PCI-MMIO branch are unchanged.
fn install_kernel_identity_permissions(nx_enabled: bool) -> Option<usize> {
    if !nx_enabled {
        return None;
    }
    let text_start = addr_of!(__kernel_text_start) as u64;
    let text_end = addr_of!(__kernel_text_end) as u64;
    let rodata_start = addr_of!(__kernel_rodata_start) as u64;
    let rodata_end = addr_of!(__kernel_rodata_end) as u64;
    let data_start = addr_of!(__kernel_data_start) as u64;
    let data_end = addr_of!(__kernel_data_end) as u64;
    let bss_start = addr_of!(__kernel_bss_start) as u64;
    let bss_end = addr_of!(__kernel_bss_end) as u64;
    let stack_start = addr_of!(__kernel_boot_stack_bottom) as u64;
    let stack_end = addr_of!(__kernel_boot_stack_top) as u64;
    let page_mask = PAGE_SIZE as u64 - 1;
    if text_start >= text_end
        || text_end > rodata_start
        || rodata_start > rodata_end
        || rodata_end > data_start
        || data_start > data_end
        || data_end > bss_start
        || bss_start > bss_end
        || bss_end > stack_start
        || stack_start >= stack_end
        || [
            text_start,
            text_end,
            rodata_start,
            rodata_end,
            data_start,
            data_end,
            bss_start,
            bss_end,
            stack_start,
            stack_end,
        ]
        .iter()
        .any(|address| address & page_mask != 0)
    {
        return None;
    }

    let first_window = text_start / KERNEL_IDENTITY_WINDOW_SIZE;
    let last_window = (stack_end - 1) / KERNEL_IDENTITY_WINDOW_SIZE;
    let window_count = last_window.checked_sub(first_window)?.checked_add(1)? as usize;
    if window_count == 0
        || window_count > KERNEL_IDENTITY_PT_COUNT
        || last_window >= 512
        || stack_end > 1 << 30
    {
        return None;
    }

    unsafe {
        let pd = addr_of_mut!(__pd).cast::<u64>();
        let page_tables = addr_of_mut!(__kernel_identity_pts).cast::<u64>();
        for slot in 0..window_count {
            let window_index = first_window as usize + slot;
            let window_base = window_index as u64 * KERNEL_IDENTITY_WINDOW_SIZE;
            let old_pde = pd.add(window_index).read();
            let expected_base = window_base & 0x000f_ffff_ffe0_0000;
            if old_pde & (PAGE_PRESENT | PAGE_HUGE) != (PAGE_PRESENT | PAGE_HUGE)
                || old_pde & 0x000f_ffff_ffe0_0000 != expected_base
            {
                return None;
            }
            let pt = page_tables.add(slot * 512);
            for index in 0..512usize {
                let physical = window_base + (index * PAGE_SIZE) as u64;
                let entry = supervisor_leaf_entry(physical, true, false, true)?;
                pt.add(index).write(entry);
            }
            if !apply_identity_permission_range(pt, window_base, text_start, text_end, false, true)
                || !apply_identity_permission_range(
                    pt,
                    window_base,
                    rodata_start,
                    rodata_end,
                    false,
                    false,
                )
                || !apply_identity_permission_range(
                    pt,
                    window_base,
                    data_start,
                    data_end,
                    true,
                    false,
                )
                || !apply_identity_permission_range(
                    pt,
                    window_base,
                    bss_start,
                    bss_end,
                    true,
                    false,
                )
                || !apply_identity_permission_range(
                    pt,
                    window_base,
                    stack_start,
                    stack_end,
                    true,
                    false,
                )
            {
                return None;
            }
            pd.add(window_index)
                .write(pt as u64 | PAGE_PRESENT | PAGE_WRITABLE);
        }

        let cr3: u64;
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
        asm!("mov cr3, {}", in(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    Some(window_count)
}

#[cfg(any(northstar_kernel_wx_test, northstar_kernel_smep_test))]
fn supervisor_leaf_for_cr3(cr3: u64, address: u64) -> Option<u64> {
    if cr3 & (PAGE_SIZE as u64 - 1) != 0 || address >= 1 << 30 {
        return None;
    }
    unsafe {
        let pml4_entry = (cr3 as *const u64)
            .add(((address >> 39) & 0x1ff) as usize)
            .read();
        if pml4_entry & PAGE_PRESENT == 0 {
            return None;
        }
        let pdpt_address = pml4_entry & PAGE_TABLE_ADDRESS_MASK;
        if pdpt_address >= 1 << 30 {
            return None;
        }
        let pdpt_entry = (pdpt_address as *const u64)
            .add(((address >> 30) & 0x1ff) as usize)
            .read();
        if pdpt_entry & PAGE_PRESENT == 0 {
            return None;
        }
        let pd_address = pdpt_entry & PAGE_TABLE_ADDRESS_MASK;
        if pd_address >= 1 << 30 {
            return None;
        }
        let pde = (pd_address as *const u64)
            .add(((address >> 21) & 0x1ff) as usize)
            .read();
        if pde & PAGE_PRESENT == 0 {
            return None;
        }
        if pde & PAGE_HUGE != 0 {
            let physical =
                (pde & 0x000f_ffff_ffe0_0000) | (address & (KERNEL_IDENTITY_WINDOW_SIZE - 1));
            let mut leaf = physical | PAGE_PRESENT;
            if pde & PAGE_WRITABLE != 0 {
                leaf |= PAGE_WRITABLE;
            }
            if pde & (1 << 63) != 0 {
                leaf |= 1 << 63;
            }
            return Some(leaf);
        }
        let pt_address = pde & PAGE_TABLE_ADDRESS_MASK;
        if pt_address >= 1 << 30 {
            return None;
        }
        let leaf = (pt_address as *const u64)
            .add(((address >> 12) & 0x1ff) as usize)
            .read();
        (leaf & PAGE_PRESENT != 0).then_some(leaf)
    }
}

#[cfg(northstar_kernel_wx_test)]
fn kernel_wx_leaf_matches(cr3: u64, address: u64, writable: bool, executable: bool) -> bool {
    let Some(entry) = supervisor_leaf_for_cr3(cr3, address) else {
        return false;
    };
    entry & PAGE_PRESENT != 0
        && entry & PAGE_USER == 0
        && (entry & PAGE_WRITABLE != 0) == writable
        && (entry & (1 << 63) != 0) != executable
        && entry & PAGE_TABLE_ADDRESS_MASK == address & PAGE_TABLE_ADDRESS_MASK
}

#[cfg(northstar_kernel_wx_test)]
fn expect_kernel_wx_write_fault(address: u64, kind: u8) -> bool {
    unsafe {
        addr_of_mut!(KERNEL_WX_EXPECTED_ADDRESS).write(address);
        addr_of_mut!(KERNEL_WX_EXPECTED_RIP)
            .write(addr_of!(northstar_kernel_wx_probe_fault_site) as u64);
        addr_of_mut!(KERNEL_WX_EXPECTED_RESUME)
            .write(addr_of!(northstar_kernel_wx_probe_resume) as u64);
        addr_of_mut!(KERNEL_WX_EXPECTED_KIND).write(kind);
        northstar_kernel_wx_probe_write(address);
        let mask = addr_of!(KERNEL_WX_FAULT_MASK).read();
        addr_of_mut!(KERNEL_WX_EXPECTED_ADDRESS).write(0);
        addr_of_mut!(KERNEL_WX_EXPECTED_RIP).write(0);
        addr_of_mut!(KERNEL_WX_EXPECTED_RESUME).write(0);
        addr_of_mut!(KERNEL_WX_EXPECTED_KIND).write(0);
        mask & kind != 0
    }
}

#[cfg(northstar_kernel_wx_test)]
fn verify_kernel_wx_boot_permissions() -> bool {
    let text = northstar_kernel_wx_probe_write as *const () as usize as u64;
    let rodata = addr_of!(KERNEL_WX_RODATA_PROBE) as u64;
    let data = addr_of!(KERNEL_WX_DATA_PROBE) as u64;
    let bss = addr_of!(KERNEL_WX_BSS_PROBE) as u64;
    let stack = addr_of!(__kernel_boot_stack_bottom) as u64;
    let cr3: u64;
    unsafe { asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags)) };
    if !kernel_wx_leaf_matches(cr3, text, false, true)
        || !kernel_wx_leaf_matches(cr3, rodata, false, false)
        || !kernel_wx_leaf_matches(cr3, data, true, false)
        || !kernel_wx_leaf_matches(cr3, bss, true, false)
        || !kernel_wx_leaf_matches(cr3, stack, true, false)
    {
        return false;
    }
    unsafe {
        write_volatile(addr_of_mut!(KERNEL_WX_DATA_PROBE), 0x5a);
        write_volatile(addr_of_mut!(KERNEL_WX_BSS_PROBE), 0xa5);
        if read_volatile(addr_of!(KERNEL_WX_DATA_PROBE)) != 0x5a
            || read_volatile(addr_of!(KERNEL_WX_BSS_PROBE)) != 0xa5
        {
            return false;
        }
        addr_of_mut!(KERNEL_WX_FAULT_MASK).write(0);
    }
    if !expect_kernel_wx_write_fault(text, 1) || !expect_kernel_wx_write_fault(rodata, 2) {
        return false;
    }
    serial_write(b"NORTHSTAR_KERNEL_WX_FAULTS_OK text=ro-write-fault rodata=ro-write-fault bss=rw-success error=0x3 cr0_wp=1 efer_nxe=1\r\n");
    true
}

#[cfg(northstar_kernel_wx_test)]
fn verify_kernel_wx_task_cr3(task_cr3: u64) -> bool {
    let text = northstar_kernel_wx_probe_write as *const () as usize as u64;
    let rodata = addr_of!(KERNEL_WX_RODATA_PROBE) as u64;
    let data = addr_of!(KERNEL_WX_DATA_PROBE) as u64;
    let bss = addr_of!(KERNEL_WX_BSS_PROBE) as u64;
    let stack = addr_of!(__kernel_boot_stack_bottom) as u64;
    kernel_wx_leaf_matches(task_cr3, text, false, true)
        && kernel_wx_leaf_matches(task_cr3, rodata, false, false)
        && kernel_wx_leaf_matches(task_cr3, data, true, false)
        && kernel_wx_leaf_matches(task_cr3, bss, true, false)
        && kernel_wx_leaf_matches(task_cr3, stack, true, false)
}

#[cfg(northstar_kernel_smep_test)]
fn verify_kernel_smep(
    task_cr3: u64,
    page_table: *const u64,
    user_entry: u64,
    supported: bool,
    enabled: bool,
) -> bool {
    let cr4: u64;
    unsafe { asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags)) };
    if supported != enabled
        || (cr4 & CR4_SMEP != 0) != enabled
        || user_entry < USER_BASE
        || user_entry >= USER_BASE + USER_WINDOW_SIZE
    {
        return false;
    }
    let user_page = user_entry & !(PAGE_SIZE as u64 - 1);
    let leaf = user_page_table_entry(page_table, user_page);
    if leaf & (PAGE_PRESENT | PAGE_USER) != (PAGE_PRESENT | PAGE_USER)
        || leaf & NO_EXECUTE != 0
        || leaf & PAGE_TABLE_ADDRESS_MASK == 0
        || leaf & PAGE_TABLE_ADDRESS_MASK >= 1 << 30
    {
        return false;
    }
    let supervisor_entry = northstar_kernel_smep_supervisor_return as *const () as usize as u64;
    let Some(supervisor_leaf) = supervisor_leaf_for_cr3(task_cr3, supervisor_entry) else {
        return false;
    };
    if supervisor_leaf & PAGE_USER != 0
        || supervisor_leaf & (PAGE_PRESENT | NO_EXECUTE) != PAGE_PRESENT
        || supervisor_leaf & PAGE_TABLE_ADDRESS_MASK != supervisor_entry & PAGE_TABLE_ADDRESS_MASK
    {
        return false;
    }
    let physical_address = (leaf & PAGE_TABLE_ADDRESS_MASK) | (user_entry & (PAGE_SIZE as u64 - 1));
    let physical_byte = physical_address as *mut u8;
    let original_byte = unsafe { read_volatile(physical_byte) };
    unsafe { write_volatile(physical_byte, 0xc3) };

    let original_cr3: u64;
    unsafe {
        asm!("mov {}, cr3", out(reg) original_cr3, options(nomem, nostack, preserves_flags));
        asm!("mov cr3, {}", in(reg) task_cr3, options(nomem, nostack, preserves_flags));
        northstar_kernel_smep_probe_jump(
            northstar_kernel_smep_supervisor_return as *const () as usize as u64,
        );
    }
    let user_fetch_rejected = if enabled {
        unsafe {
            addr_of_mut!(KERNEL_SMEP_EXPECTED_ADDRESS).write(user_entry);
            addr_of_mut!(KERNEL_SMEP_EXPECTED_RIP).write(user_entry);
            addr_of_mut!(KERNEL_SMEP_EXPECTED_RESUME)
                .write(addr_of!(northstar_kernel_smep_probe_resume) as u64);
            addr_of_mut!(KERNEL_SMEP_FAULT_OBSERVED).write(false);
            northstar_kernel_smep_probe_jump(user_entry);
            let observed = addr_of!(KERNEL_SMEP_FAULT_OBSERVED).read();
            addr_of_mut!(KERNEL_SMEP_EXPECTED_ADDRESS).write(0);
            addr_of_mut!(KERNEL_SMEP_EXPECTED_RIP).write(0);
            addr_of_mut!(KERNEL_SMEP_EXPECTED_RESUME).write(0);
            observed
        }
    } else {
        unsafe { northstar_kernel_smep_probe_jump(user_entry) };
        false
    };
    unsafe {
        asm!("mov cr3, {}", in(reg) original_cr3, options(nomem, nostack, preserves_flags));
        write_volatile(physical_byte, original_byte);
    }
    if enabled {
        if !user_fetch_rejected {
            return false;
        }
        serial_write(b"NORTHSTAR_SMEP_ENFORCEMENT_OK cpuid=1 enabled=1 user_page=ux cpl0_user_fetch=fault error=0x11 supervisor_fetch=pass\r\n");
    } else {
        serial_write(b"NORTHSTAR_SMEP_DISABLED_OK cpuid=0 enabled=0 user_page=ux cpl0_user_fetch=allowed supervisor_fetch=pass\r\n");
    }
    true
}

#[cfg(northstar_kernel_smap_test)]
fn smap_current_ac_set() -> bool {
    let flags: u64;
    unsafe { asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
    flags & (1 << 18) != 0
}

#[cfg(northstar_kernel_smap_test)]
unsafe fn arm_kernel_smap_fault(address: u64, rip: u64, resume: u64, error_code: u64, kind: u8) {
    unsafe {
        addr_of_mut!(KERNEL_SMAP_EXPECTED_ADDRESS).write(address);
        addr_of_mut!(KERNEL_SMAP_EXPECTED_RIP).write(rip);
        addr_of_mut!(KERNEL_SMAP_EXPECTED_RESUME).write(resume);
        addr_of_mut!(KERNEL_SMAP_EXPECTED_ERROR).write(error_code);
        addr_of_mut!(KERNEL_SMAP_EXPECTED_KIND).write(kind);
    }
}

#[cfg(northstar_kernel_smap_test)]
fn verify_kernel_smap(
    task_cr3: u64,
    page_table: *const u64,
    supported: bool,
    enabled: bool,
) -> bool {
    const UNMAPPED_FAULT_ADDRESS: u64 = 0xffff_8000_0000_0000;
    let cr4: u64;
    unsafe { asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags)) };
    if supported != enabled
        || (cr4 & CR4_SMAP != 0) != enabled
        || KERNEL_SMAP_ENABLED.load(Ordering::Relaxed) != enabled
        || task_cr3 == 0
    {
        return false;
    }

    let user_address = USER_STACK_PAGE + 64;
    let leaf = user_page_table_entry(page_table, user_address);
    if leaf & (PAGE_PRESENT | PAGE_USER | PAGE_WRITABLE)
        != (PAGE_PRESENT | PAGE_USER | PAGE_WRITABLE)
        || leaf & NO_EXECUTE == 0
        || leaf & PAGE_TABLE_ADDRESS_MASK == 0
        || leaf & PAGE_TABLE_ADDRESS_MASK >= 1 << 30
    {
        return false;
    }
    let physical_address =
        (leaf & PAGE_TABLE_ADDRESS_MASK) | (user_address & (PAGE_SIZE as u64 - 1));
    let physical_byte = physical_address as *mut u8;

    let original_cr3: u64;
    unsafe {
        asm!("mov {}, cr3", out(reg) original_cr3, options(nomem, nostack, preserves_flags));
        asm!("mov cr3, {}", in(reg) task_cr3, options(nomem, nostack, preserves_flags));
    }
    let original_byte = unsafe { read_volatile(physical_byte) };
    let mut okay = true;
    unsafe { write_volatile(physical_byte, 0x5a) };

    unsafe { addr_of_mut!(KERNEL_SMAP_FAULT_MASK).write(0) };
    if enabled {
        unsafe {
            arm_kernel_smap_fault(
                user_address,
                addr_of!(northstar_kernel_smap_probe_read_fault_site) as u64,
                addr_of!(northstar_kernel_smap_probe_read_resume) as u64,
                0x1,
                0x1,
            );
            let _ = northstar_kernel_smap_probe_read(user_address);
        }
        okay &= unsafe { addr_of!(KERNEL_SMAP_FAULT_MASK).read() & 0x1 != 0 };
        okay &= !smap_current_ac_set();
    } else {
        okay &= unsafe { northstar_kernel_smap_probe_read(user_address) } == 0x5a;
    }

    if enabled {
        unsafe {
            arm_kernel_smap_fault(
                user_address,
                addr_of!(northstar_kernel_smap_probe_write_fault_site) as u64,
                addr_of!(northstar_kernel_smap_probe_write_resume) as u64,
                0x3,
                0x2,
            );
            northstar_kernel_smap_probe_write(user_address, 0xa6);
        }
        okay &= unsafe { addr_of!(KERNEL_SMAP_FAULT_MASK).read() & 0x2 != 0 };
        okay &= unsafe { read_volatile(physical_byte) } == 0x5a;
        okay &= !smap_current_ac_set();
    } else {
        unsafe { write_volatile(physical_byte, 0xa6) };
        okay &= unsafe { read_volatile(physical_byte) } == 0xa6;
    }

    unsafe { write_volatile(physical_byte, 0x5a) };
    let saved_task_index = current_index();
    let saved_task_id = current_id();
    let test_task_id = runtime_task(0).task_id.get();
    unsafe {
        addr_of_mut!(CURRENT_TASK_INDEX).write(0);
        addr_of_mut!(CURRENT_TASK_ID).write(test_task_id);
    }
    let usercopy_fault_site = addr_of!(northstar_uaccess_fault_site) as u64;
    let usercopy_fault_fixup = addr_of!(northstar_uaccess_fault_fixup) as u64;
    okay &= usercopy_fault_fixup_target(
        IDT_PAGE_FAULT_VECTOR,
        KERNEL_CODE_SELECTOR as u64,
        0,
        user_address,
        usercopy_fault_site,
        user_address,
        0x1000,
    ) == Some(usercopy_fault_fixup);
    okay &= usercopy_fault_fixup_target(
        IDT_PAGE_FAULT_VECTOR,
        KERNEL_CODE_SELECTOR as u64,
        0x2,
        user_address,
        usercopy_fault_site,
        0x1000,
        user_address,
    ) == Some(usercopy_fault_fixup);
    okay &= usercopy_fault_fixup_target(
        IDT_PAGE_FAULT_VECTOR,
        KERNEL_CODE_SELECTOR as u64,
        0x2,
        user_address,
        usercopy_fault_site,
        user_address,
        0x1000,
    )
    .is_none();
    okay &= usercopy_fault_fixup_target(
        IDT_PAGE_FAULT_VECTOR,
        KERNEL_CODE_SELECTOR as u64,
        0,
        user_address,
        usercopy_fault_site + 1,
        user_address,
        0x1000,
    )
    .is_none();
    okay &= usercopy_fault_fixup_target(
        IDT_PAGE_FAULT_VECTOR,
        USER_CODE_SELECTOR,
        0,
        user_address,
        usercopy_fault_site,
        user_address,
        0x1000,
    )
    .is_none();
    okay &= usercopy_fault_fixup_target(
        IDT_PAGE_FAULT_VECTOR,
        KERNEL_CODE_SELECTOR as u64,
        0x4,
        user_address,
        usercopy_fault_site,
        user_address,
        0x1000,
    )
    .is_none();
    okay &= usercopy_fault_fixup_target(
        13,
        KERNEL_CODE_SELECTOR as u64,
        0,
        user_address,
        usercopy_fault_site,
        user_address,
        0x1000,
    )
    .is_none();
    okay &= usercopy_fault_fixup_target(
        IDT_PAGE_FAULT_VECTOR,
        KERNEL_CODE_SELECTOR as u64,
        0,
        UNMAPPED_FAULT_ADDRESS,
        usercopy_fault_site,
        UNMAPPED_FAULT_ADDRESS,
        0x1000,
    )
    .is_none();

    let user_pt_index = ((user_address - USER_BASE) / PAGE_SIZE as u64) as usize;
    let user_pte = unsafe { (page_table as *mut u64).add(user_pt_index) };
    unsafe { addr_of_mut!(KERNEL_USERCOPY_FAULT_MASK).write(0) };
    if user_range_is_accessible(0, user_address, 1, false) {
        let restore_entry = unsafe { read_volatile(user_pte) };
        unsafe {
            addr_of_mut!(KERNEL_USERCOPY_FAULT_PTE).write(user_pte);
            addr_of_mut!(KERNEL_USERCOPY_FAULT_PAGE).write(user_address & !(PAGE_SIZE as u64 - 1));
        }
        let mut faulted_output = [0xa5];
        okay &= !copy_from_user(0, user_address, &mut faulted_output);
        okay &= unsafe { read_volatile(user_pte) == 0 };
        okay &= unsafe {
            addr_of!(KERNEL_USERCOPY_FAULT_MASK).read() & 0x1 != 0
                && addr_of!(KERNEL_USERCOPY_LAST_ADDRESS).read() == user_address
                && addr_of!(KERNEL_USERCOPY_LAST_ERROR).read() == 0
                && addr_of!(KERNEL_USERCOPY_LAST_RIP).read() == usercopy_fault_site
                && addr_of!(KERNEL_USERCOPY_LAST_SAVED_AC).read() == enabled
        };
        okay &= !smap_current_ac_set();
        unsafe {
            addr_of_mut!(KERNEL_USERCOPY_FAULT_PTE).write(core::ptr::null_mut());
            addr_of_mut!(KERNEL_USERCOPY_FAULT_PAGE).write(0);
            write_volatile(user_pte, restore_entry);
            asm!("invlpg [{}]", in(reg) user_address, options(nostack, preserves_flags));
        }
    } else {
        okay = false;
    }

    if user_range_is_accessible(0, user_address, 1, true) {
        let restore_entry = unsafe { read_volatile(user_pte) };
        unsafe {
            addr_of_mut!(KERNEL_USERCOPY_FAULT_PTE).write(user_pte);
            addr_of_mut!(KERNEL_USERCOPY_FAULT_PAGE).write(user_address & !(PAGE_SIZE as u64 - 1));
        }
        let replacement = [0xc3];
        okay &= !copy_to_user(0, user_address, &replacement);
        okay &= unsafe { read_volatile(user_pte) == 0 };
        okay &= unsafe {
            addr_of!(KERNEL_USERCOPY_FAULT_MASK).read() & 0x2 != 0
                && addr_of!(KERNEL_USERCOPY_LAST_ADDRESS).read() == user_address
                && addr_of!(KERNEL_USERCOPY_LAST_ERROR).read() == 0x2
                && addr_of!(KERNEL_USERCOPY_LAST_RIP).read() == usercopy_fault_site
                && addr_of!(KERNEL_USERCOPY_LAST_SAVED_AC).read() == enabled
        };
        okay &= unsafe { read_volatile(physical_byte) } == 0x5a;
        okay &= !smap_current_ac_set();
        unsafe {
            addr_of_mut!(KERNEL_USERCOPY_FAULT_PTE).write(core::ptr::null_mut());
            addr_of_mut!(KERNEL_USERCOPY_FAULT_PAGE).write(0);
            write_volatile(user_pte, restore_entry);
            asm!("invlpg [{}]", in(reg) user_address, options(nostack, preserves_flags));
        }
    } else {
        okay = false;
    }

    let mut copied = [0u8; 1];
    okay &= copy_from_user(0, user_address, &mut copied) && copied[0] == 0x5a;
    okay &= !smap_current_ac_set();
    let replacement = [0x3c];
    okay &= copy_to_user(0, user_address, &replacement);
    okay &= unsafe { read_volatile(physical_byte) } == replacement[0];
    okay &= !smap_current_ac_set();
    unsafe {
        addr_of_mut!(CURRENT_TASK_INDEX).write(saved_task_index);
        addr_of_mut!(CURRENT_TASK_ID).write(saved_task_id);
    }

    if enabled {
        unsafe {
            arm_kernel_smap_fault(
                UNMAPPED_FAULT_ADDRESS,
                addr_of!(northstar_kernel_smap_probe_fault_with_ac_fault_site) as u64,
                addr_of!(northstar_kernel_smap_probe_fault_with_ac_resume) as u64,
                0,
                0x4,
            );
        }
        let ac_restored =
            unsafe { northstar_kernel_smap_probe_fault_with_ac(UNMAPPED_FAULT_ADDRESS) };
        okay &= ac_restored == 1 && !smap_current_ac_set();
        okay &= unsafe { addr_of!(KERNEL_SMAP_FAULT_MASK).read() & 0x4 != 0 };
    } else {
        okay &= unsafe { addr_of!(KERNEL_SMAP_FAULT_MASK).read() == 0 };
    }

    unsafe {
        write_volatile(physical_byte, original_byte);
        asm!("mov cr3, {}", in(reg) original_cr3, options(nomem, nostack, preserves_flags));
    }
    if !okay {
        return false;
    }
    if enabled {
        serial_write(b"NORTHSTAR_SMAP_ENFORCEMENT_OK cpuid=1 enabled=1 user_read=fault:0x1 user_write=fault:0x3 helper_read=pass helper_write=pass entry_ac=cleared return_ac=restored\r\n");
    } else {
        serial_write(b"NORTHSTAR_SMAP_DISABLED_OK cpuid=0 enabled=0 user_read=allowed user_write=allowed helper_read=pass helper_write=pass\r\n");
    }
    serial_write(b"NORTHSTAR_USERCOPY_FIXUP_OK read_pf=0x0 write_pf=0x2 exact_rip=pass direction=pass fault_address=pass saved_ac=cleared return_ac=cleared pte_restore=pass normal_copy=pass negative_match=pass\r\n");
    true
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
        if addr_of!(PCI_MMIO_MAPPING_READY).read() {
            pdpt.add(3).write(addr_of!(PCI_MMIO_PD.0) as u64 | 0x3);
        }
        pd.add(0).write(pt as u64 | 0x7); // one bounded 2-MiB user page-table window
        pml4_address
    }
}

/// Install PCI BAR pages within the 3–4 GiB identity-map slot. Device registers
/// remain supervisor-only and uncached. A bounded table pool covers distinct
/// 2 MiB windows without replacing earlier BAR mappings.
fn reject_pci_mmio_mapping(base: u64, size: u32, reason: u8) -> bool {
    unsafe {
        addr_of_mut!(PCI_MMIO_LAST_FAILURE_REASON).write(reason);
        addr_of_mut!(PCI_MMIO_LAST_FAILURE_BASE).write(base);
        addr_of_mut!(PCI_MMIO_LAST_FAILURE_SIZE).write(size);
    }
    false
}

fn map_pci_mmio(base: u64, size: u32) -> bool {
    unsafe { addr_of_mut!(PCI_MMIO_LAST_FAILURE_REASON).write(0) };
    let Some(end) = base.checked_add(size as u64) else {
        return reject_pci_mmio_mapping(base, size, 1);
    };
    if base < 0xc000_0000
        || end > 0x1_0000_0000
        || size == 0
        || base & 0xfff != 0
        || size & 0xfff != 0
        || ((base >> 21) != ((end - 1) >> 21))
        || (base >> 30) != 3
    {
        return reject_pci_mmio_mapping(base, size, 2);
    }
    let pd_index = ((base >> 21) & 0x1ff) as usize;
    let first_pt_index = ((base >> 12) & 0x1ff) as usize;
    let page_count = (size as usize) / PAGE_SIZE;
    if page_count == 0 || first_pt_index + page_count > 512 {
        return reject_pci_mmio_mapping(base, size, 3);
    }
    unsafe {
        let pd = addr_of_mut!(PCI_MMIO_PD.0).cast::<u64>();
        let pts = addr_of_mut!(PCI_MMIO_PTS).cast::<PciPageTable>();
        let pd_indices = addr_of_mut!(PCI_MMIO_PD_INDICES).cast::<usize>();
        let shared_pdpt = addr_of_mut!(__pdpt).cast::<u64>();
        let expected_pdpt = addr_of!(PCI_MMIO_PD.0) as u64 | 0x3;
        if !addr_of!(PCI_MMIO_MAPPING_READY).read() {
            if shared_pdpt.add(3).read() != 0 {
                return reject_pci_mmio_mapping(base, size, 5);
            }
            write_bytes(pd, 0, 512);
            write_bytes(pts.cast::<u64>(), 0, PCI_MMIO_PT_CAPACITY * 512);
            for slot in 0..PCI_MMIO_PT_CAPACITY {
                pd_indices.add(slot).write(usize::MAX);
            }
            addr_of_mut!(PCI_MMIO_PT_COUNT).write(0);
            shared_pdpt.add(3).write(expected_pdpt);
            addr_of_mut!(PCI_MMIO_MAPPING_READY).write(true);
        } else if shared_pdpt.add(3).read() & !(1 << 5) != expected_pdpt {
            return reject_pci_mmio_mapping(base, size, 4);
        }

        let mut slot = 0;
        let mut pt_count = addr_of!(PCI_MMIO_PT_COUNT).read();
        while slot < pt_count && pd_indices.add(slot).read() != pd_index {
            slot += 1;
        }
        if slot == pt_count {
            if pt_count >= PCI_MMIO_PT_CAPACITY {
                return reject_pci_mmio_mapping(base, size, 7);
            }
            let pt = pts.add(slot).cast::<u64>();
            pd_indices.add(slot).write(pd_index);
            pd.add(pd_index).write(pt as u64 | 0x3);
            pt_count += 1;
            addr_of_mut!(PCI_MMIO_PT_COUNT).write(pt_count);
        }
        let pt = pts.add(slot).cast::<u64>();
        for page in 0..page_count {
            let physical = base + (page * PAGE_SIZE) as u64;
            let mapping = physical | 0x1 | 0x2 | 0x8 | 0x10;
            let existing = pt.add(first_pt_index + page).read();
            if existing != 0 && existing & !((1 << 5) | (1 << 6)) != mapping {
                return reject_pci_mmio_mapping(base, size, 6);
            }
        }
        for page in 0..page_count {
            let physical = base + (page * PAGE_SIZE) as u64;
            let index = first_pt_index + page;
            let existing = pt.add(index).read();
            // P=1, RW=1, PWT=1, PCD=1, US=0: supervisor uncached MMIO.
            pt.add(index)
                .write(physical | 0x1 | 0x2 | 0x8 | 0x10 | (existing & 0x60));
        }
        let cr3: u64;
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
        asm!("mov cr3, {}", in(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    true
}

fn user_page_table_entry(pt: *const u64, virtual_address: u64) -> u64 {
    let index = ((virtual_address - USER_BASE) / PAGE_SIZE as u64) as usize;
    unsafe { pt.add(index).read() }
}

fn anonymous_table_entry_matches(entry: u64, child_frame: u64) -> bool {
    const ALLOWED: u64 = 0x000f_ffff_ffff_f000 | 0x27; // address, P/RW/US, Accessed
    child_frame != 0
        && child_frame & (PAGE_SIZE as u64 - 1) == 0
        && entry & 0x000f_ffff_ffff_f000 == child_frame
        && entry & 0x7 == 0x7
        && entry & !ALLOWED == 0
}

fn active_anonymous_leaf(runtime: &RuntimeTask, page_address: u64, mmap: bool) -> Option<*mut u64> {
    let owned = &runtime.owned_frames;
    if runtime.cr3 == 0
        || owned.count < PAGE_TABLE_FRAME_COUNT
        || owned.count > MAX_TASK_OWNED_FRAMES
        || page_address & (PAGE_SIZE as u64 - 1) != 0
        || (mmap && !(USER_MMAP_BASE..USER_MMAP_END).contains(&page_address))
        || (!mmap && !(USER_HEAP_START..USER_HEAP_END).contains(&page_address))
    {
        return None;
    }

    let root_frame = owned.addresses[0];
    let pdpt_frame = owned.addresses[1];
    let directory_frame = owned.addresses[2];
    let leaf_frame = if mmap {
        runtime.mmap_page_table_frame
    } else {
        owned.addresses[3]
    };
    if runtime.cr3 & 0x000f_ffff_ffff_f000 != root_frame
        || (0..PAGE_TABLE_FRAME_COUNT).any(|index| {
            let frame = owned.addresses[index];
            frame == 0
                || frame & (PAGE_SIZE as u64 - 1) != 0
                || owned.addresses[..owned.count]
                    .iter()
                    .filter(|candidate| **candidate == frame)
                    .count()
                    != 1
                || !frame_allocator_mut().is_allocated_address(frame)
        })
        || !owned.addresses[..owned.count].contains(&leaf_frame)
        || owned.addresses[..owned.count]
            .iter()
            .filter(|candidate| **candidate == leaf_frame)
            .count()
            != 1
        || !frame_allocator_mut().is_allocated_address(leaf_frame)
    {
        return None;
    }

    let active_cr3: u64;
    unsafe { asm!("mov {}, cr3", out(reg) active_cr3, options(nomem, nostack, preserves_flags)) };
    if active_cr3 & 0x000f_ffff_ffff_f000 != root_frame {
        return None;
    }

    let pml4_index = ((page_address >> 39) & 0x1ff) as usize;
    let pdpt_index = ((page_address >> 30) & 0x1ff) as usize;
    let directory_index = ((page_address >> 21) & 0x1ff) as usize;
    let leaf_index = ((page_address >> 12) & 0x1ff) as usize;
    let root = root_frame as *const u64;
    let pdpt = pdpt_frame as *const u64;
    let directory = directory_frame as *const u64;
    if !anonymous_table_entry_matches(unsafe { root.add(pml4_index).read_volatile() }, pdpt_frame)
        || !anonymous_table_entry_matches(
            unsafe { pdpt.add(pdpt_index).read_volatile() },
            directory_frame,
        )
        || !anonymous_table_entry_matches(
            unsafe { directory.add(directory_index).read_volatile() },
            leaf_frame,
        )
    {
        return None;
    }
    Some((leaf_frame as *mut u64).wrapping_add(leaf_index))
}

fn anonymous_owned_frame_occurrences(runtime: &RuntimeTask, frame: u64) -> Option<usize> {
    let index = current_index();
    if index >= MAX_RUNTIME_TASKS || frame == 0 {
        return None;
    }
    let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
    let active_owner = &tasks[index];
    if active_owner.task_id != runtime.task_id
        || active_owner.cr3 != runtime.cr3
        || runtime.owned_frames.count > MAX_TASK_OWNED_FRAMES
    {
        return None;
    }
    let mut occurrences = 0usize;
    for (task_index, task) in tasks.iter().enumerate() {
        let owned_frames = if task_index == index {
            &runtime.owned_frames
        } else {
            &task.owned_frames
        };
        if owned_frames.count > MAX_TASK_OWNED_FRAMES {
            return None;
        }
        occurrences += owned_frames.addresses[..owned_frames.count]
            .iter()
            .filter(|owned_frame| **owned_frame == frame)
            .count();
    }
    Some(occurrences)
}

fn reclaim_anonymous_page(runtime: &mut RuntimeTask, page_address: u64, mmap: bool) -> bool {
    let Some(leaf) = active_anonymous_leaf(runtime, page_address, mmap) else {
        return false;
    };
    let leaf_entry = unsafe { leaf.read_volatile() };
    let (accounted_frame, ledger_valid) = if mmap {
        let accounted = runtime.mmap_state.physical_for_page(page_address);
        (accounted.unwrap_or(0), accounted.is_some())
    } else {
        let slot = ((page_address - USER_HEAP_START) / PAGE_SIZE as u64) as usize;
        let accounted = runtime.heap_frames.get(slot).copied().unwrap_or(0);
        (
            accounted,
            slot < MAX_DEMAND_PAGES && !runtime.heap_reclaimed[slot],
        )
    };
    let Some(occurrences) = anonymous_owned_frame_occurrences(runtime, accounted_frame) else {
        return false;
    };
    let candidate_valid = clean_zero_page_candidate(
        leaf_entry,
        accounted_frame,
        unsafe { addr_of!(NX_ENABLED).read() },
        occurrences,
    );
    let owned =
        runtime.owned_frames.addresses[..runtime.owned_frames.count].contains(&accounted_frame);
    let allocated = frame_allocator_mut().is_allocated_address(accounted_frame);
    let indexed = FrameAllocator::frame_index(accounted_frame).is_some();
    if !ledger_valid || !candidate_valid || !owned || !allocated || !indexed {
        return false;
    }

    unsafe {
        leaf.write_volatile(0);
        asm!("invlpg [{}]", in(reg) page_address, options(nostack, preserves_flags));
    }
    let ledger_updated = if mmap {
        runtime
            .mmap_state
            .unrecord_frame(page_address, accounted_frame)
    } else {
        let slot = ((page_address - USER_HEAP_START) / PAGE_SIZE as u64) as usize;
        runtime.heap_frames[slot] = 0;
        runtime.heap_reclaimed[slot] = true;
        true
    };
    if !ledger_updated || !remove_owned_frame_set(&mut runtime.owned_frames, &[accounted_frame]) {
        unsafe {
            leaf.write_volatile(leaf_entry);
            asm!("invlpg [{}]", in(reg) page_address, options(nostack, preserves_flags));
        }
        if mmap {
            let _ = runtime
                .mmap_state
                .record_frame(page_address, accounted_frame);
        } else {
            let slot = ((page_address - USER_HEAP_START) / PAGE_SIZE as u64) as usize;
            runtime.heap_frames[slot] = accounted_frame;
            runtime.heap_reclaimed[slot] = false;
        }
        serial_write(b"NORTHSTAR_KERNEL_FAIL anonymous_reclaim_ledger\r\n");
        exit_qemu(0x11);
    }

    unsafe { clear_physical_frame(accounted_frame) };
    let Some(frame_index) = FrameAllocator::frame_index(accounted_frame) else {
        serial_write(b"NORTHSTAR_KERNEL_FAIL anonymous_reclaim_frame_index\r\n");
        exit_qemu(0x11);
    };
    if frame_allocator_mut().release(frame_index).is_err() {
        serial_write(b"NORTHSTAR_KERNEL_FAIL anonymous_reclaim_release\r\n");
        exit_qemu(0x11);
    }

    #[cfg(northstar_anon_reclaim_test)]
    unsafe {
        if mmap {
            let count = addr_of_mut!(OBSERVED_ANON_MMAP_RECLAIMS);
            count.write(count.read().saturating_add(1));
        } else {
            let count = addr_of_mut!(OBSERVED_ANON_HEAP_RECLAIMS);
            count.write(count.read().saturating_add(1));
        }
    }
    serial_write(b"NORTHSTAR_ANON_RECLAIM kind=");
    serial_write(if mmap { b"mmap" } else { b"heap" });
    serial_write(b" va=");
    serial_write_hex(page_address);
    serial_write(b" frame=");
    serial_write_hex(accounted_frame);
    serial_write(b" dirty=0 zeroed=1\r\n");
    true
}

fn reclaim_one_clean_anonymous_page(runtime: &mut RuntimeTask) -> bool {
    if runtime.heap_break >= USER_HEAP_START && runtime.heap_break <= USER_HEAP_END {
        let mut address = USER_HEAP_START;
        while address < runtime.heap_break {
            let slot = ((address - USER_HEAP_START) / PAGE_SIZE as u64) as usize;
            if slot < MAX_DEMAND_PAGES
                && runtime.heap_frames[slot] != 0
                && !runtime.heap_reclaimed[slot]
                && reclaim_anonymous_page(runtime, address, false)
            {
                return true;
            }
            address += PAGE_SIZE as u64;
        }
    }
    for slot in 0..MAX_MMAP_PAGES {
        let Some((address, frame)) = runtime.mmap_state.page_at_slot(slot) else {
            continue;
        };
        if frame != 0
            && (USER_MMAP_BASE..USER_MMAP_END).contains(&address)
            && reclaim_anonymous_page(runtime, address, true)
        {
            return true;
        }
    }
    false
}

fn allocate_anonymous_zero_frame(runtime: &mut RuntimeTask) -> Option<u64> {
    allocate_owned_frame(&mut runtime.owned_frames).or_else(|| {
        if reclaim_one_clean_anonymous_page(runtime) {
            allocate_owned_frame(&mut runtime.owned_frames)
        } else {
            None
        }
    })
}

fn user_stack_guard_layout_valid(pt: *const u64) -> bool {
    user_page_table_entry(pt, USER_STACK_PAGE) & 0x7 == 0x7
        && user_page_table_entry(pt, USER_STACK_GUARD_PAGE) == 0
}

unsafe fn map_user_page(
    pt: *mut u64,
    virtual_address: u64,
    physical_page: *const u8,
    segment_flags: u32,
    nx_enabled: bool,
) -> bool {
    if virtual_address < USER_BASE
        || virtual_address >= USER_BASE + USER_WINDOW_SIZE
        || virtual_address & (PAGE_SIZE as u64 - 1) != 0
        || virtual_address == USER_STACK_GUARD_PAGE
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
    if runtime.heap_break < USER_HEAP_START || runtime.heap_break > USER_HEAP_END {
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
    let old_entry = unsafe { page_table.add(index).read_volatile() };
    if old_entry != 0 {
        return false;
    }
    #[cfg(northstar_anon_reclaim_test)]
    let was_reclaimed = runtime.heap_reclaimed[heap_slot];
    let Some(physical_address) = allocate_anonymous_zero_frame(runtime) else {
        return false;
    };
    let mut entry = physical_address | 0x7; // present + writable + user; allocate_owned_frame zeroed it
    if unsafe { addr_of!(NX_ENABLED).read() } {
        entry |= 1u64 << 63;
    }
    unsafe {
        page_table.add(index).write_volatile(entry);
        asm!("invlpg [{}]", in(reg) page_address, options(nostack, preserves_flags));
    }
    runtime.heap_frames[heap_slot] = physical_address;
    runtime.heap_reclaimed[heap_slot] = false;
    #[cfg(northstar_anon_reclaim_test)]
    if page_address == USER_HEAP_START {
        let task_index = current_index();
        if task_index < 2 {
            unsafe {
                let frames = addr_of_mut!(OBSERVED_ANON_HEAP_BASE_FRAMES);
                frames.cast::<u64>().add(task_index).write(physical_address);
            }
        }
    }
    #[cfg(northstar_anon_reclaim_test)]
    if was_reclaimed {
        unsafe {
            let count = addr_of_mut!(OBSERVED_ANON_HEAP_REFAULTS);
            count.write(count.read().saturating_add(1));
        }
    }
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

fn ensure_mmap_page_table(runtime: &mut RuntimeTask) -> Option<*mut u64> {
    const PAGE_MASK: u64 = 0x000f_ffff_ffff_f000;
    let directory_frame = *runtime.owned_frames.addresses.get(2)?;
    if runtime.cr3 == 0
        || directory_frame == 0
        || directory_frame & (PAGE_SIZE as u64 - 1) != 0
        || !runtime.owned_frames.addresses[..runtime.owned_frames.count].contains(&directory_frame)
    {
        return None;
    }
    let directory = directory_frame as *mut u64;
    let directory_index = ((USER_MMAP_BASE >> 21) & 0x1ff) as usize;
    let entry = unsafe { directory.add(directory_index).read() };
    if runtime.mmap_page_table_frame != 0 {
        let table_frame = runtime.mmap_page_table_frame;
        if table_frame & (PAGE_SIZE as u64 - 1) != 0
            || !runtime.owned_frames.addresses[..runtime.owned_frames.count].contains(&table_frame)
            || entry & 0x7 != 0x7
            || entry & PAGE_MASK != table_frame
        {
            return None;
        }
        return Some(table_frame as *mut u64);
    }
    if entry != 0 {
        return None;
    }
    let table_frame = allocate_owned_frame(&mut runtime.owned_frames)?;
    unsafe { directory.add(directory_index).write(table_frame | 0x7) };
    runtime.mmap_page_table_frame = table_frame;
    #[cfg(northstar_brk_test)]
    unsafe {
        let counts = addr_of_mut!(OBSERVED_MMAP_FRAME_COUNTS);
        let slot = counts.cast::<u8>().add(current_index());
        slot.write(slot.read().saturating_add(1));
    }
    Some(table_frame as *mut u64)
}

fn resolve_anonymous_mmap_fault(
    runtime: &mut RuntimeTask,
    fault_address: u64,
    error_code: u64,
) -> bool {
    let Some(page_address) =
        candidate_page(fault_address, error_code, USER_MMAP_BASE, USER_MMAP_END)
    else {
        return false;
    };
    if runtime.mmap_state.physical_for_page(page_address) != Some(0)
        || runtime.cr3 == 0
        || !unsafe { addr_of!(NX_ENABLED).read() }
    {
        return false;
    }
    #[cfg(any(northstar_fat16_boot, northstar_mmap_protection_test))]
    let Some(read_only) = runtime.mmap_state.page_is_read_only(page_address) else {
        return false;
    };
    #[cfg(not(any(northstar_fat16_boot, northstar_mmap_protection_test)))]
    let read_only = false;
    #[cfg(northstar_anon_reclaim_test)]
    let was_reclaimed = runtime.mmap_state.was_reclaimed(page_address);
    let page_table = match ensure_mmap_page_table(runtime) {
        Some(table) => table,
        None if reclaim_one_clean_anonymous_page(runtime) => {
            let Some(table) = ensure_mmap_page_table(runtime) else {
                return false;
            };
            table
        }
        None => return false,
    };
    let index = ((page_address - USER_MMAP_BASE) / PAGE_SIZE as u64) as usize;
    if index >= 512 || unsafe { page_table.add(index).read_volatile() } != 0 {
        return false;
    }
    let Some(physical_address) = allocate_anonymous_zero_frame(runtime) else {
        return false;
    };
    let flags = if read_only { PF_R } else { PF_R | PF_W };
    let Some(entry) = user_leaf_entry(physical_address, flags, true) else {
        serial_write(b"NORTHSTAR_KERNEL_FAIL mmap_leaf_policy\r\n");
        exit_qemu(0x11);
    };
    if !runtime
        .mmap_state
        .record_frame(page_address, physical_address)
    {
        serial_write(b"NORTHSTAR_KERNEL_FAIL mmap_frame_accounting\r\n");
        exit_qemu(0x11);
    }
    #[cfg(northstar_anon_reclaim_test)]
    if was_reclaimed {
        unsafe {
            let count = addr_of_mut!(OBSERVED_ANON_MMAP_REFAULTS);
            count.write(count.read().saturating_add(1));
        }
    }
    #[cfg(northstar_brk_test)]
    unsafe {
        let counts = addr_of_mut!(OBSERVED_MMAP_FRAME_COUNTS);
        let slot = counts.cast::<u8>().add(current_index());
        slot.write(slot.read().saturating_add(1));
    }
    unsafe {
        page_table.add(index).write_volatile(entry);
        asm!("invlpg [{}]", in(reg) page_address, options(nostack, preserves_flags));
    }
    #[cfg(northstar_mmap_protection_test)]
    if read_only && page_address == USER_MMAP_BASE {
        if env!("NORTHSTAR_MMAP_PROTECTION_SCENARIO") != "lazy"
            || error_code != 0x6
            || !user_leaf_read_only_matches(entry, physical_address, true)
        {
            serial_write(b"NORTHSTAR_KERNEL_FAIL mmap_protection_lazy_map_policy\r\n");
            exit_qemu(0x11);
        }
        unsafe { addr_of_mut!(OBSERVED_MMAP_PROTECTION_LAZY_MAP).write(true) };
        serial_write(b"NORTHSTAR_MMAP_PROTECTION_LAZY_MAP task=");
        serial_write_u32(runtime.task_id.get());
        serial_write(b" va=");
        serial_write_hex(page_address);
        serial_write(b" frame=");
        serial_write_hex(physical_address);
        serial_write(b" pte=");
        serial_write_hex(entry);
        serial_write(b" error=0x0000000000000006 ro_nx=1 retry_write_fault_expected=1\r\n");
    }
    serial_write(b"NORTHSTAR_MMAP_ZERO_MAP task=");
    serial_write_u32(runtime.task_id.get());
    serial_write(b" vaddr=");
    serial_write_hex(page_address);
    serial_write(b" frame=");
    serial_write_hex(physical_address);
    serial_write(b" table=");
    serial_write_hex(runtime.mmap_page_table_frame);
    serial_write(b" pte=");
    serial_write_hex(entry);
    serial_write(b" access=");
    serial_write(if error_code & demand_page::PF_WRITE != 0 {
        b"write"
    } else {
        b"read"
    });
    serial_write(b" zeroed=1 private=1 nx=1\r\n");
    true
}

fn anonymous_mmap_leaf_entry(runtime: &RuntimeTask, page_address: u64) -> u64 {
    if runtime.mmap_page_table_frame == 0
        || page_address < USER_MMAP_BASE
        || page_address >= USER_MMAP_END
        || page_address & (PAGE_SIZE as u64 - 1) != 0
    {
        return 0;
    }
    let index = ((page_address - USER_MMAP_BASE) / PAGE_SIZE as u64) as usize;
    if index >= 512 {
        return 0;
    }
    unsafe {
        (runtime.mmap_page_table_frame as *const u64)
            .add(index)
            .read()
    }
}

fn remove_owned_frame_set(owned: &mut OwnedFrames, released: &[u64]) -> bool {
    for (position, frame) in released.iter().enumerate() {
        if *frame == 0
            || !owned.addresses[..owned.count].contains(frame)
            || released[..position].contains(frame)
        {
            return false;
        }
    }
    let previous_count = owned.count;
    let mut write_index = 0usize;
    for read_index in 0..previous_count {
        let frame = owned.addresses[read_index];
        if !released.contains(&frame) {
            owned.addresses[write_index] = frame;
            write_index += 1;
        }
    }
    owned.addresses[write_index..previous_count].fill(0);
    owned.count = write_index;
    previous_count - write_index == released.len()
}

fn release_anonymous_mmap(
    runtime: &mut RuntimeTask,
    start: u64,
    length: u64,
) -> Result<usize, MappingError> {
    if !runtime.mmap_state.exact_region(start, length) {
        return Err(MappingError::NotExactRegion);
    }
    let end = start
        .checked_add(length)
        .ok_or(MappingError::AddressOverflow)?;
    let page_count =
        usize::try_from(length / PAGE_SIZE as u64).map_err(|_| MappingError::InvalidLength)?;
    if page_count == 0 || page_count > MAX_MMAP_PAGES {
        return Err(MappingError::InvalidLength);
    }

    let release_table = runtime.mmap_state.active_region_count() == 1;
    let mut physical_frames = [0u64; MAX_MMAP_PAGES + 1];
    let mut allocator_indices = [0usize; MAX_MMAP_PAGES + 1];
    let mut data_count = 0usize;
    let table_frame = runtime.mmap_page_table_frame;
    let page_table = if table_frame == 0 {
        None
    } else {
        if table_frame & (PAGE_SIZE as u64 - 1) != 0
            || !runtime.owned_frames.addresses[..runtime.owned_frames.count].contains(&table_frame)
            || runtime.owned_frames.count <= 2
        {
            return Err(MappingError::NotExactRegion);
        }
        let directory = runtime.owned_frames.addresses[2] as *const u64;
        let directory_index = ((USER_MMAP_BASE >> 21) & 0x1ff) as usize;
        let directory_entry = unsafe { directory.add(directory_index).read() };
        if directory_entry & 0x7 != 0x7 || directory_entry & 0x000f_ffff_ffff_f000 != table_frame {
            return Err(MappingError::NotExactRegion);
        }
        Some(table_frame as *mut u64)
    };

    let mut address = start;
    while address < end {
        let Some(physical_address) = runtime.mmap_state.physical_for_page(address) else {
            return Err(MappingError::NotExactRegion);
        };
        let leaf = if let Some(page_table) = page_table {
            let index = ((address - USER_MMAP_BASE) / PAGE_SIZE as u64) as usize;
            if index >= 512 {
                return Err(MappingError::NotExactRegion);
            }
            unsafe { page_table.add(index).read() }
        } else {
            0
        };
        if physical_address == 0 {
            if leaf != 0 {
                return Err(MappingError::NotExactRegion);
            }
        } else {
            if leaf & 0x7 != 0x7
                || leaf & 0x000f_ffff_ffff_f000 != physical_address
                || leaf & (1u64 << 63) == 0
                || !runtime.owned_frames.addresses[..runtime.owned_frames.count]
                    .contains(&physical_address)
            {
                return Err(MappingError::NotExactRegion);
            }
            let frame_index = FrameAllocator::frame_index(physical_address)
                .ok_or(MappingError::NotExactRegion)?;
            physical_frames[data_count] = physical_address;
            allocator_indices[data_count] = frame_index;
            data_count += 1;
        }
        address += PAGE_SIZE as u64;
    }

    if release_table {
        if let Some(page_table) = page_table {
            for index in 0..512 {
                let page_address = USER_MMAP_BASE + index as u64 * PAGE_SIZE as u64;
                let leaf = unsafe { page_table.add(index).read() };
                if (page_address < start || page_address >= end) && leaf != 0 {
                    return Err(MappingError::NotExactRegion);
                }
            }
            let table_index = data_count;
            physical_frames[table_index] = table_frame;
            allocator_indices[table_index] =
                FrameAllocator::frame_index(table_frame).ok_or(MappingError::NotExactRegion)?;
        }
    }
    let released_count = data_count + usize::from(release_table && page_table.is_some());
    if released_count != 0
        && frame_allocator_mut()
            .release_batch(&allocator_indices[..released_count])
            .is_err()
    {
        return Err(MappingError::NotExactRegion);
    }
    for frame in &physical_frames[..released_count] {
        serial_write(b"NORTHSTAR_MMAP_FRAME_RELEASE task=");
        serial_write_u32(runtime.task_id.get());
        serial_write(b" frame=");
        serial_write_hex(*frame);
        serial_write(b" reason=munmap\r\n");
    }
    #[cfg(northstar_brk_test)]
    unsafe {
        let counts = addr_of_mut!(OBSERVED_MMAP_FRAME_COUNTS);
        let slot = counts.cast::<u8>().add(current_index());
        slot.write(slot.read().saturating_sub(released_count as u8));
    }

    for index in 0..page_count {
        if let Some(page_table) = page_table {
            let page_index = ((start + index as u64 * PAGE_SIZE as u64 - USER_MMAP_BASE)
                / PAGE_SIZE as u64) as usize;
            unsafe { page_table.add(page_index).write(0) };
        }
        let page_address = start + index as u64 * PAGE_SIZE as u64;
        unsafe {
            asm!("invlpg [{}]", in(reg) page_address, options(nostack, preserves_flags));
        }
    }
    if release_table && page_table.is_some() {
        let directory = runtime.owned_frames.addresses[2] as *mut u64;
        let directory_index = ((USER_MMAP_BASE >> 21) & 0x1ff) as usize;
        unsafe { directory.add(directory_index).write(0) };
        runtime.mmap_page_table_frame = 0;
    }
    for frame in &physical_frames[..released_count] {
        unsafe { clear_physical_frame(*frame) };
    }
    if !remove_owned_frame_set(
        &mut runtime.owned_frames,
        &physical_frames[..released_count],
    ) || !runtime.mmap_state.remove_region(start, length)
    {
        serial_write(b"NORTHSTAR_KERNEL_FAIL mmap_unmap_accounting\r\n");
        exit_qemu(0x11);
    }
    Ok(data_count)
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
    let kernel_start = addr_of!(__kernel_start) as u64;
    let kernel_end = addr_of!(__kernel_end) as u64;
    let boot_stack_start = addr_of!(__kernel_boot_stack_bottom) as u64;
    let boot_stack_end = addr_of!(__kernel_boot_stack_top) as u64;
    // The low-MiB reservation covers IVT/BDA, BIOS/video/device space, the
    // boot sector, E820 staging/header, and real-mode stack. The protected-
    // mode stack is reserved by linker-defined bounds outside kernel/BSS.
    // Staged builds use 0x80000; FAT16-loaded builds use 4 MiB for user ELF.
    let user_elf_buffer_start = USER_ELF_PHYS_BASE;
    let user_elf_buffer_end = user_elf_buffer_start + USER_ELF_MAX_BYTES as u64;
    let reserved = [
        PhysicalRange::new(0, FRAME_POOL_START),
        PhysicalRange::new(kernel_start, kernel_end),
        PhysicalRange::new(
            E820_BUFFER_ADDR as u64,
            E820_BUFFER_ADDR as u64 + (MAX_E820_ENTRIES * E820_ENTRY_SIZE) as u64,
        ),
        PhysicalRange::new(0x0000_0700, 0x0000_0718),
        PhysicalRange::new(0x0000_7c00, 0x0000_7e00),
        PhysicalRange::new(user_elf_buffer_start, user_elf_buffer_end),
        PhysicalRange::new(boot_stack_start, boot_stack_end),
    ];
    let test_limit = if cfg!(northstar_frame_allocator_test) {
        Some(FRAME_TEST_POOL_FRAMES)
    } else if cfg!(northstar_anon_reclaim_test) {
        Some(ANON_RECLAIM_TEST_POOL_FRAMES)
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

#[cfg(any(
    northstar_fat16_boot,
    northstar_user_fault_test,
    northstar_anon_reclaim_test,
    northstar_mmap_protection_test,
    northstar_process_lifecycle_test
))]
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

#[cfg(any(not(northstar_fat16_boot), northstar_fat32_user_abi_test))]
fn boot_user_elf_bytes() -> Option<&'static [u8]> {
    let size = unsafe { (BOOT_ELF_SIZE_ADDR as *const u32).read_unaligned() as usize };
    if size == 0 || size > USER_ELF_MAX_BYTES {
        return None;
    }
    Some(unsafe { from_raw_parts(USER_ELF_PHYS_BASE as *const u8, size) })
}

#[cfg(any(northstar_fat16_boot, northstar_fat32_test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StorageBackend {
    Ata,
    Virtio,
    Nvme,
    #[cfg(northstar_fat16_boot)]
    UsbMsc,
}

#[cfg(any(northstar_fat16_boot, northstar_fat32_test))]
static mut STORAGE_BACKEND: StorageBackend = StorageBackend::Ata;

#[cfg(any(northstar_fat16_boot, northstar_fat32_test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StorageError {
    Ata(AtaError),
    Virtio(virtio_blk::Error),
    Nvme(nvme::Error),
    #[cfg(northstar_fat16_boot)]
    UsbMsc(xhci::Error),
    ReadOnly,
}

#[cfg(any(northstar_fat16_boot, northstar_fat32_test))]
impl StorageError {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ata(error) => error.as_str(),
            Self::Virtio(error) => error.as_str(),
            Self::Nvme(error) => error.as_str(),
            #[cfg(northstar_fat16_boot)]
            Self::UsbMsc(_) => "usb_msc_error",
            Self::ReadOnly => "read_only",
        }
    }
}

#[cfg(any(northstar_fat16_boot, northstar_fat32_test))]
struct AtaFatDisk {
    sector_count: u32,
}

#[cfg(any(northstar_fat16_boot, northstar_fat32_test))]
impl fat16::SectorDevice for AtaFatDisk {
    type Error = StorageError;

    fn sector_count(&self) -> u32 {
        self.sector_count
    }

    fn read_sector(
        &mut self,
        lba: u32,
        sector: &mut [u8; fat16::SECTOR_SIZE],
    ) -> Result<(), Self::Error> {
        match unsafe { addr_of!(STORAGE_BACKEND).read() } {
            StorageBackend::Ata => ata_pio::read_sector(lba, sector).map_err(StorageError::Ata),
            StorageBackend::Virtio => {
                virtio_blk::read_sector(lba, sector).map_err(StorageError::Virtio)
            }
            StorageBackend::Nvme => nvme::read_sector(lba, sector).map_err(StorageError::Nvme),
            #[cfg(northstar_fat16_boot)]
            StorageBackend::UsbMsc => xhci::read_sector(lba, sector).map_err(StorageError::UsbMsc),
        }
    }

    fn write_sector(
        &mut self,
        lba: u32,
        sector: &[u8; fat16::SECTOR_SIZE],
    ) -> Result<(), Self::Error> {
        match unsafe { addr_of!(STORAGE_BACKEND).read() } {
            StorageBackend::Ata => ata_pio::write_sector(lba, sector).map_err(StorageError::Ata),
            StorageBackend::Virtio => {
                fat16::write_and_flush(|| virtio_blk::write_sector(lba, sector), virtio_blk::flush)
                    .map_err(StorageError::Virtio)
            }
            StorageBackend::Nvme => {
                fat16::write_and_flush(|| nvme::write_sector(lba, sector), nvme::flush)
                    .map_err(StorageError::Nvme)
            }
            #[cfg(northstar_fat16_boot)]
            StorageBackend::UsbMsc => Err(StorageError::ReadOnly),
        }
    }

    fn read_sectors(&mut self, lba: u32, buffer: &mut [u8]) -> Result<(), Self::Error> {
        match unsafe { addr_of!(STORAGE_BACKEND).read() } {
            StorageBackend::Ata => ata_pio::read_sectors(lba, buffer).map_err(StorageError::Ata),
            StorageBackend::Virtio => {
                virtio_blk::read_sectors(lba, buffer).map_err(StorageError::Virtio)
            }
            StorageBackend::Nvme => nvme::read_sectors(lba, buffer).map_err(StorageError::Nvme),
            #[cfg(northstar_fat16_boot)]
            StorageBackend::UsbMsc => xhci::read_sectors(lba, buffer).map_err(StorageError::UsbMsc),
        }
    }

    fn write_sectors(&mut self, lba: u32, buffer: &[u8]) -> Result<(), Self::Error> {
        match unsafe { addr_of!(STORAGE_BACKEND).read() } {
            StorageBackend::Ata => ata_pio::write_sectors(lba, buffer).map_err(StorageError::Ata),
            StorageBackend::Virtio => {
                fat16::write_and_flush(|| virtio_blk::write_sectors(lba, buffer), virtio_blk::flush)
                    .map_err(StorageError::Virtio)
            }
            StorageBackend::Nvme => {
                fat16::write_and_flush(|| nvme::write_sectors(lba, buffer), nvme::flush)
                    .map_err(StorageError::Nvme)
            }
            #[cfg(northstar_fat16_boot)]
            StorageBackend::UsbMsc => Err(StorageError::ReadOnly),
        }
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        match unsafe { addr_of!(STORAGE_BACKEND).read() } {
            StorageBackend::Ata => ata_pio::flush_cache().map_err(StorageError::Ata),
            StorageBackend::Virtio => virtio_blk::flush().map_err(StorageError::Virtio),
            StorageBackend::Nvme => nvme::flush().map_err(StorageError::Nvme),
            #[cfg(northstar_fat16_boot)]
            StorageBackend::UsbMsc => Err(StorageError::ReadOnly),
        }
    }
}

#[cfg(any(northstar_fat16_boot, northstar_fat32_test))]
fn initialize_storage_device() -> Result<DeviceInfo, StorageError> {
    match unsafe { virtio_blk::discover_and_initialize(map_pci_mmio) } {
        Ok(Some(info)) => {
            unsafe { addr_of_mut!(STORAGE_BACKEND).write(StorageBackend::Virtio) };
            serial_write(b"NORTHSTAR_VIRTIO_BLK_READY bdf=");
            serial_write_u32(info.pci.bus as u32);
            serial_write_byte(b':');
            serial_write_u32(info.pci.device as u32);
            serial_write_byte(b'.');
            serial_write_u32(info.pci.function as u32);
            serial_write(b" sectors=");
            serial_write_u32(info.sector_count);
            serial_write(b" sector_bytes=512 flush=enabled queue=split8\r\n");
            Ok(DeviceInfo {
                sector_count: info.sector_count,
            })
        }
        Ok(None) => match unsafe { nvme::discover_and_initialize(map_pci_mmio) } {
            Ok(Some(info)) => {
                unsafe { addr_of_mut!(STORAGE_BACKEND).write(StorageBackend::Nvme) };
                serial_write(b"NORTHSTAR_NVME_READY bdf=");
                serial_write_u32(info.pci.bus as u32);
                serial_write_byte(b':');
                serial_write_u32(info.pci.device as u32);
                serial_write_byte(b'.');
                serial_write_u32(info.pci.function as u32);
                serial_write(b" nsid=");
                serial_write_u32(info.namespace_id);
                serial_write(b" sectors=");
                serial_write_u32(info.sector_count);
                serial_write(b" sector_bytes=512 flush=enabled queue=admin8+io8 poll=1\r\n");
                Ok(DeviceInfo {
                    sector_count: info.sector_count,
                })
            }
            Ok(None) => {
                #[cfg(northstar_fat16_boot)]
                match xhci::mass_storage_status() {
                    Ok(Some(sector_count)) => {
                        unsafe { addr_of_mut!(STORAGE_BACKEND).write(StorageBackend::UsbMsc) };
                        serial_write(b"NORTHSTAR_USB_MSC_READY sectors=");
                        serial_write_u32(sector_count);
                        serial_write(b" sector_bytes=512 lun=0 transport=bot readonly=1\r\n");
                        serial_write(
                            b"NORTHSTAR_STORAGE_BACKEND_READY kind=usb_msc readonly=1\r\n",
                        );
                        return Ok(DeviceInfo { sector_count });
                    }
                    Ok(None) => {}
                    Err(error) => return Err(StorageError::UsbMsc(error)),
                }
                unsafe { addr_of_mut!(STORAGE_BACKEND).write(StorageBackend::Ata) };
                let info = initialize_ata_primary_master().map_err(StorageError::Ata)?;
                serial_write(b"NORTHSTAR_STORAGE_BACKEND_READY kind=ata_pio\r\n");
                Ok(info)
            }
            Err(error) => {
                serial_write(b"NORTHSTAR_NVME_INIT_ERROR reason=");
                serial_write(error.as_str().as_bytes());
                serial_write(b" code=");
                serial_write_u32(error.code() as u32);
                serial_write(b"\r\n");
                Err(StorageError::Nvme(error))
            }
        },
        Err(error) => {
            serial_write(b"NORTHSTAR_VIRTIO_BLK_INIT_ERROR reason=");
            serial_write(error.as_str().as_bytes());
            serial_write(b" code=");
            serial_write_u32(error.code() as u32);
            if let virtio_blk::Error::MalformedCapabilityListAt { offset, header } = error {
                serial_write(b" cap_offset=");
                serial_write_u32(offset as u32);
                serial_write(b" cap_header=");
                serial_write_hex(header as u64);
            }
            if let virtio_blk::Error::MmioMapFailed = &error {
                let (reason, base, size) = unsafe {
                    (
                        addr_of!(PCI_MMIO_LAST_FAILURE_REASON).read(),
                        addr_of!(PCI_MMIO_LAST_FAILURE_BASE).read(),
                        addr_of!(PCI_MMIO_LAST_FAILURE_SIZE).read(),
                    )
                };
                serial_write(b" map_reject=");
                serial_write_u32(reason as u32);
                serial_write(b" bar=");
                serial_write_hex(base);
                serial_write(b" size=");
                serial_write_u32(size);
                serial_write(b" pd=");
                serial_write_u32(((base >> 21) & 0x1ff) as u32);
                serial_write(b" pt=");
                serial_write_u32(((base >> 12) & 0x1ff) as u32);
                serial_write(b" pdpt3=");
                serial_write_hex(unsafe { addr_of!(__pdpt).cast::<u64>().add(3).read() });
                serial_write(b" want=");
                serial_write_hex(unsafe { addr_of!(PCI_MMIO_PD.0) as u64 | 0x3 });
                serial_write(b" map_ready=");
                serial_write_u32(unsafe { addr_of!(PCI_MMIO_MAPPING_READY).read() as u32 });
            }
            serial_write(b"\r\n");
            Err(StorageError::Virtio(error))
        }
    }
}

#[cfg(northstar_fat16_boot)]
fn fat16_storage_source() -> &'static [u8] {
    match unsafe { addr_of!(STORAGE_BACKEND).read() } {
        StorageBackend::Ata => b"primary_master",
        StorageBackend::Virtio => b"virtio",
        StorageBackend::Nvme => b"nvme",
        StorageBackend::UsbMsc => b"usb_msc",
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

#[cfg(northstar_fat16_test)]
fn verify_usb_msc_read_only(device: &mut AtaFatDisk) -> Result<(), StorageError> {
    if unsafe { addr_of!(STORAGE_BACKEND).read() } != StorageBackend::UsbMsc {
        return Ok(());
    }

    let mut before = [0u8; fat16::SECTOR_SIZE];
    fat16::SectorDevice::read_sector(device, 0, &mut before)?;
    let bot_commands_before = xhci::bot_command_count();
    let single_write = fat16::SectorDevice::write_sector(device, 0, &before);
    let batch_write = fat16::SectorDevice::write_sectors(device, 0, &before);
    let flush = fat16::SectorDevice::flush(device);
    let bot_commands_after = xhci::bot_command_count();
    if single_write != Err(StorageError::ReadOnly)
        || batch_write != Err(StorageError::ReadOnly)
        || flush != Err(StorageError::ReadOnly)
        || bot_commands_before != bot_commands_after
    {
        return Err(StorageError::ReadOnly);
    }

    let mut after = [0u8; fat16::SECTOR_SIZE];
    fat16::SectorDevice::read_sector(device, 0, &mut after)?;
    if before != after {
        return Err(StorageError::ReadOnly);
    }
    serial_write(b"NORTHSTAR_USB_MSC_READONLY_OK write_sector=blocked write_sectors=blocked flush=blocked bot_commands_unchanged=1 data_unchanged=1\r\n");
    Ok(())
}

#[cfg(all(northstar_fat16_boot, not(northstar_fat32_user_abi_test)))]
fn load_fat16_user_elf() -> Result<&'static [u8], fat16::Error<StorageError>> {
    let info = initialize_storage_device().map_err(fat16::Error::Device)?;
    unsafe { addr_of_mut!(FAT16_DEVICE_SECTORS).write(info.sector_count) };
    let mut device = AtaFatDisk {
        sector_count: info.sector_count,
    };
    #[cfg(northstar_fat16_test)]
    verify_usb_msc_read_only(&mut device).map_err(fat16::Error::Device)?;
    let volume = fat16::Volume::mount(&mut device)?;
    let output = unsafe {
        core::slice::from_raw_parts_mut(USER_ELF_PHYS_BASE as *mut u8, USER_ELF_MAX_BYTES)
    };
    let path = fat16_boot_path();
    let size = volume.read_file(&mut device, path, output)?;
    let elf_bytes = unsafe { from_raw_parts(USER_ELF_PHYS_BASE as *const u8, size) };
    serial_write(b"NORTHSTAR_FAT16_FILE_LOADED name=");
    serial_write(path.as_bytes());
    serial_write(b" bytes=");
    serial_write_u32(size as u32);
    serial_write(b" crc32=");
    serial_write_hex(crc32(elf_bytes) as u64);
    serial_write(b" readonly=1 source=");
    serial_write(fat16_storage_source());
    serial_write(b"\r\n");
    Ok(elf_bytes)
}

#[cfg(northstar_fat16_boot)]
fn report_fat16_rejection(error: fat16::Error<StorageError>) -> ! {
    serial_write(b"NORTHSTAR_FAT16_REJECTED reason=");
    serial_write(error.as_str().as_bytes());
    if let fat16::Error::Device(device_error) = error {
        serial_write(b" device=");
        serial_write(device_error.as_str().as_bytes());
    }
    serial_write(b"\r\n");
    exit_qemu(0x13)
}

#[cfg(northstar_fat32_test)]
fn report_fat32_test_failure(reason: &[u8]) -> ! {
    serial_write(b"NORTHSTAR_FAT32_QEMU_FAIL reason=");
    serial_write(reason);
    serial_write(b"\r\n");
    exit_qemu(0x14)
}

#[cfg(northstar_fat32_test)]
fn fat32_test_require(condition: bool, reason: &[u8]) {
    if !condition {
        report_fat32_test_failure(reason);
    }
}

#[cfg(northstar_fat32_test)]
fn fat32_test_name_is(entry: &fat16::UnicodeLongDirectoryEntry, expected: &[u8]) -> bool {
    entry.name.get(..expected.len()) == Some(expected) && entry.name.get(expected.len()) == Some(&0)
}

#[cfg(northstar_fat32_test)]
fn run_fat32_boot_test() -> ! {
    let info = match initialize_storage_device() {
        Ok(info) => info,
        Err(error) => {
            serial_write(b"NORTHSTAR_FAT32_QEMU_FAIL reason=device_");
            serial_write(error.as_str().as_bytes());
            serial_write(b"\r\n");
            exit_qemu(0x14);
        }
    };
    let mut device = AtaFatDisk {
        sector_count: info.sector_count,
    };
    let volume = match fat16::fat32::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => {
            serial_write(b"NORTHSTAR_FAT32_QEMU_FAIL reason=mount_");
            serial_write(error.as_str().as_bytes());
            serial_write(b"\r\n");
            exit_qemu(0x14);
        }
    };
    fat32_test_require(volume.volume_start() == 2048, b"mbr_hidden_lba");
    fat32_test_require(volume.root_cluster() == 7, b"root_cluster_semantics");

    let mut page_entries = [fat16::UnicodeLongDirectoryEntry {
        name: [0; fat16::MAX_LFN_UTF8_BYTES + 1],
        short_name: [0; 11],
        attributes: 0,
        size: 0,
        has_long_name: 0,
    }; 2];
    let first_page = match volume.list_directory_unicode_page(&mut device, "", 0, &mut page_entries)
    {
        Ok(page) => page,
        Err(error) => {
            serial_write(b"NORTHSTAR_FAT32_QEMU_FAIL reason=list_");
            serial_write(error.as_str().as_bytes());
            serial_write(b"\r\n");
            exit_qemu(0x14);
        }
    };
    fat32_test_require(
        first_page.count == 2 && first_page.next_cursor == 2,
        b"directory_page_1",
    );
    fat32_test_require(
        fat32_test_name_is(&page_entries[0], "文档😀.TXT".as_bytes())
            && page_entries[0].short_name == *b"FILE~1  TXT"
            && page_entries[0].has_long_name == 1,
        b"unicode_surrogate_name",
    );
    fat32_test_require(
        page_entries[1].short_name == *b"NESTED     " && page_entries[1].attributes & 0x10 != 0,
        b"nested_directory_record",
    );

    let second_page = match volume.list_directory_unicode_page(
        &mut device,
        "",
        first_page.next_cursor,
        &mut page_entries,
    ) {
        Ok(page) => page,
        Err(error) => {
            serial_write(b"NORTHSTAR_FAT32_QEMU_FAIL reason=list_page2_");
            serial_write(error.as_str().as_bytes());
            serial_write(b"\r\n");
            exit_qemu(0x14);
        }
    };
    fat32_test_require(
        second_page.count == 1
            && second_page.next_cursor == 3
            && page_entries[0].short_name == *b"PAGE1   BIN",
        b"directory_page_2",
    );

    let metadata = match volume.stat_path(&mut device, "文档😀.TXT") {
        Ok(metadata) => metadata,
        Err(error) => {
            serial_write(b"NORTHSTAR_FAT32_QEMU_FAIL reason=stat_");
            serial_write(error.as_str().as_bytes());
            serial_write(b"\r\n");
            exit_qemu(0x14);
        }
    };
    fat32_test_require(
        metadata.size == 700 && metadata.attributes & 0x10 == 0,
        b"unicode_path_lookup",
    );

    let mut full_file = [0u8; 700];
    let bytes_read = match volume.read_file(&mut device, "文档😀.TXT", &mut full_file) {
        Ok(count) => count,
        Err(error) => {
            serial_write(b"NORTHSTAR_FAT32_QEMU_FAIL reason=read_file_");
            serial_write(error.as_str().as_bytes());
            serial_write(b"\r\n");
            exit_qemu(0x14);
        }
    };
    fat32_test_require(bytes_read == full_file.len(), b"full_file_length");
    for (index, byte) in full_file.iter().enumerate() {
        fat32_test_require(
            *byte == ((index * 17 + 3) & 0xff) as u8,
            b"full_file_contents",
        );
    }

    let mut cross_cluster = [0u8; 24];
    let range_read = match volume.read_file_at(&mut device, "文档😀.TXT", 500, &mut cross_cluster)
    {
        Ok(count) => count,
        Err(error) => {
            serial_write(b"NORTHSTAR_FAT32_QEMU_FAIL reason=read_range_");
            serial_write(error.as_str().as_bytes());
            serial_write(b"\r\n");
            exit_qemu(0x14);
        }
    };
    fat32_test_require(range_read == cross_cluster.len(), b"cross_cluster_length");
    for (index, byte) in cross_cluster.iter().enumerate() {
        let absolute = 500 + index;
        fat32_test_require(
            *byte == ((absolute * 17 + 3) & 0xff) as u8,
            b"cross_cluster_contents",
        );
    }

    let mut nested_file = [0u8; 4];
    let nested_count = match volume.read_file(&mut device, "NESTED/CHILD.TXT", &mut nested_file) {
        Ok(count) => count,
        Err(error) => {
            serial_write(b"NORTHSTAR_FAT32_QEMU_FAIL reason=nested_read_");
            serial_write(error.as_str().as_bytes());
            serial_write(b"\r\n");
            exit_qemu(0x14);
        }
    };
    fat32_test_require(
        nested_count == 4 && nested_file == *b"nest",
        b"nested_path_read",
    );

    serial_write(b"NORTHSTAR_FAT32_QEMU_OK start_lba=2048 root_cluster=7 unicode_path=1 directory_pagination=1 nested_lookup=1 cross_cluster_read=1 readonly=1\r\n");
    exit_qemu(0x10)
}

#[cfg(northstar_fat32_user_abi_test)]
fn prepare_fat32_user_abi_test() {
    let info = match initialize_storage_device() {
        Ok(info) => info,
        Err(error) => {
            serial_write(b"NORTHSTAR_FAT32_USER_ABI_FAIL reason=device_");
            serial_write(error.as_str().as_bytes());
            serial_write(b"\r\n");
            exit_qemu(0x14);
        }
    };
    unsafe { addr_of_mut!(FAT16_DEVICE_SECTORS).write(info.sector_count) };
    let mut device = AtaFatDisk {
        sector_count: info.sector_count,
    };
    let volume = match fat16::fat32::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => {
            serial_write(b"NORTHSTAR_FAT32_USER_ABI_FAIL reason=mount_");
            serial_write(error.as_str().as_bytes());
            serial_write(b"\r\n");
            exit_qemu(0x14);
        }
    };
    if volume.volume_start() != 2048 || volume.root_cluster() != 7 {
        serial_write(b"NORTHSTAR_FAT32_USER_ABI_FAIL reason=volume_identity\r\n");
        exit_qemu(0x14);
    }
    let backend = unsafe { addr_of!(STORAGE_BACKEND).read() };
    if backend != StorageBackend::Ata {
        let flush_count = || match backend {
            StorageBackend::Ata => 0,
            StorageBackend::Virtio => virtio_blk::flush_count(),
            StorageBackend::Nvme => nvme::flush_count(),
            #[cfg(northstar_fat16_boot)]
            StorageBackend::UsbMsc => 0,
        };
        let before = flush_count();
        let probe_lba = volume.volume_start();
        let mut probe_sector = [0u8; fat16::SECTOR_SIZE];
        if let Err(error) =
            fat16::SectorDevice::read_sector(&mut device, probe_lba, &mut probe_sector)
        {
            serial_write(b"NORTHSTAR_FAT32_USER_ABI_FAIL reason=durability_probe_read_");
            serial_write(error.as_str().as_bytes());
            serial_write(b"\r\n");
            exit_qemu(0x14);
        }
        if let Err(error) = fat16::SectorDevice::write_sector(&mut device, probe_lba, &probe_sector)
        {
            serial_write(b"NORTHSTAR_FAT32_USER_ABI_FAIL reason=durability_probe_write_");
            serial_write(error.as_str().as_bytes());
            serial_write(b"\r\n");
            exit_qemu(0x14);
        }
        let after = flush_count();
        if after <= before {
            serial_write(
                b"NORTHSTAR_FAT32_USER_ABI_FAIL reason=durability_probe_missing_flush\r\n",
            );
            exit_qemu(0x14);
        }
        let flush_delta = after - before;
        serial_write(b"NORTHSTAR_FAT32_USER_ABI_DURABILITY_PROBE backend=");
        serial_write(match backend {
            StorageBackend::Ata => b"ata" as &[u8],
            StorageBackend::Virtio => b"virtio",
            StorageBackend::Nvme => b"nvme",
            #[cfg(northstar_fat16_boot)]
            StorageBackend::UsbMsc => b"usb_msc",
        });
        serial_write(b" flush_delta=");
        serial_write_u32(flush_delta);
        serial_write(b" unchanged=1\r\n");
    }
    serial_write(
        b"NORTHSTAR_FAT32_USER_ABI_VOLUME_READY start_lba=2048 root_cluster=7 root_writable=1\r\n",
    );
}

#[cfg(any(northstar_fat16_boot, northstar_kernel_smap_test))]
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
        (address >= FRAME_POOL_START && address < FRAME_POOL_END).then_some(address)
    }

    if cr3 & (PAGE_SIZE as u64 - 1) != 0 || cr3 < FRAME_POOL_START || cr3 >= FRAME_POOL_END {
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

#[cfg(any(northstar_fat16_boot, northstar_kernel_smap_test))]
fn user_range_is_accessible(index: usize, address: u64, length: usize, writable: bool) -> bool {
    if length == 0 {
        return true;
    }
    let Some(end) = address.checked_add(length as u64) else {
        return false;
    };
    let in_image_window = address >= USER_BASE && end <= USER_BASE + USER_WINDOW_SIZE;
    let in_mmap_window = address >= USER_MMAP_BASE && end <= USER_MMAP_END;
    if (!in_image_window && !in_mmap_window) || end <= address {
        return false;
    }
    let runtime = runtime_task(index);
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

fn usercopy_fault_fixup_target(
    vector: u64,
    cs: u64,
    error_code: u64,
    fault_address: u64,
    rip: u64,
    rsi: u64,
    rdi: u64,
) -> Option<u64> {
    if vector != IDT_PAGE_FAULT_VECTOR || cs & 3 != 0 || error_code & !0x3 != 0 {
        return None;
    }
    let in_image_window =
        fault_address >= USER_BASE && fault_address < USER_BASE + USER_WINDOW_SIZE;
    let in_mmap_window = fault_address >= USER_MMAP_BASE && fault_address < USER_MMAP_END;
    if !in_image_window && !in_mmap_window {
        return None;
    }
    let write_fault = error_code & 0x2 != 0;
    if (write_fault && fault_address != rdi) || (!write_fault && fault_address != rsi) {
        return None;
    }

    let table_start = addr_of!(__northstar_kernel_extable_start) as usize;
    let table_end = addr_of!(__northstar_kernel_extable_end) as usize;
    let rodata_start = addr_of!(__kernel_rodata_start) as usize;
    let rodata_end = addr_of!(__kernel_rodata_end) as usize;
    let text_start = addr_of!(__kernel_text_start) as u64;
    let text_end = addr_of!(__kernel_text_end) as u64;
    if table_start & 7 != 0
        || table_end < table_start
        || (table_end - table_start) % 16 != 0
        || table_start < rodata_start
        || table_end > rodata_end
        || rip < text_start
        || rip >= text_end
    {
        return None;
    }

    let mut entry = table_start;
    while entry < table_end {
        let (fault_rip, fixup_rip) = unsafe {
            let words = entry as *const u64;
            (words.read(), words.add(1).read())
        };
        if fault_rip == rip {
            return (fixup_rip >= text_start && fixup_rip < text_end).then_some(fixup_rip);
        }
        entry += 16;
    }
    None
}

#[cfg(northstar_kernel_smap_test)]
unsafe fn unmap_usercopy_test_page_after_preflight(address: u64) {
    let page = address & !(PAGE_SIZE as u64 - 1);
    let armed_page = unsafe { addr_of!(KERNEL_USERCOPY_FAULT_PAGE).read() };
    let entry = unsafe { addr_of!(KERNEL_USERCOPY_FAULT_PTE).read() };
    if entry.is_null() || armed_page != page {
        return;
    }
    unsafe {
        addr_of_mut!(KERNEL_USERCOPY_FAULT_PTE).write(core::ptr::null_mut());
        addr_of_mut!(KERNEL_USERCOPY_FAULT_PAGE).write(0);
        entry.write_volatile(0);
        asm!("invlpg [{}]", in(reg) page, options(nostack, preserves_flags));
    }
}

#[cfg(any(northstar_fat16_boot, northstar_kernel_smap_test))]
fn copy_from_user(index: usize, address: u64, output: &mut [u8]) -> bool {
    if !user_range_is_accessible(index, address, output.len(), false) {
        return false;
    }
    if !output.is_empty() {
        let smap = KERNEL_SMAP_ENABLED.load(Ordering::Relaxed);
        #[cfg(northstar_kernel_smap_test)]
        unsafe {
            unmap_usercopy_test_page_after_preflight(address);
        }
        if unsafe {
            northstar_uaccess_copy(
                output.as_mut_ptr(),
                address as *const u8,
                output.len(),
                u64::from(smap),
            )
        } != 0
        {
            return false;
        }
    }
    true
}

#[cfg(any(northstar_fat16_boot, northstar_kernel_smap_test))]
fn copy_to_user(index: usize, address: u64, input: &[u8]) -> bool {
    if !user_range_is_accessible(index, address, input.len(), true) {
        return false;
    }
    if !input.is_empty() {
        let smap = KERNEL_SMAP_ENABLED.load(Ordering::Relaxed);
        #[cfg(northstar_kernel_smap_test)]
        unsafe {
            unmap_usercopy_test_page_after_preflight(address);
        }
        if unsafe {
            northstar_uaccess_copy(
                address as *mut u8,
                input.as_ptr(),
                input.len(),
                u64::from(smap),
            )
        } != 0
        {
            return false;
        }
    }
    true
}

#[cfg(northstar_fat16_boot)]
fn read_user_path(index: usize, address: u64) -> Result<([u8; fat16::MAX_PATH_BYTES], usize), i64> {
    read_user_normalized_path(index, address, false)
}

#[cfg(northstar_fat16_boot)]
fn read_user_raw_path(
    index: usize,
    address: u64,
) -> Result<([u8; fat16::MAX_PATH_INPUT_BYTES], usize), i64> {
    let mut path = [0u8; fat16::MAX_PATH_INPUT_BYTES];
    for offset in 0..=path.len() {
        let source = address.checked_add(offset as u64).ok_or(ABI_BAD_ADDRESS)?;
        let mut byte = [0u8; 1];
        if !copy_from_user(index, source, &mut byte) {
            return Err(ABI_BAD_ADDRESS);
        }
        if byte[0] == 0 {
            if offset == 0 {
                return Err(ABI_INVALID_ARGUMENT);
            }
            core::str::from_utf8(&path[..offset]).map_err(|_| ABI_INVALID_ARGUMENT)?;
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
fn read_user_directory_path(
    index: usize,
    address: u64,
) -> Result<([u8; fat16::MAX_PATH_BYTES], usize), i64> {
    read_user_normalized_path(index, address, true)
}

#[cfg(northstar_fat16_boot)]
fn read_user_normalized_path(
    index: usize,
    address: u64,
    empty_means_root: bool,
) -> Result<([u8; fat16::MAX_PATH_BYTES], usize), i64> {
    let mut path = [0u8; fat16::MAX_PATH_INPUT_BYTES];
    for offset in 0..=path.len() {
        let source = address.checked_add(offset as u64).ok_or(ABI_BAD_ADDRESS)?;
        let mut byte = [0u8; 1];
        if !copy_from_user(index, source, &mut byte) {
            return Err(ABI_BAD_ADDRESS);
        }
        if byte[0] == 0 {
            if offset == 0 {
                if empty_means_root {
                    return Ok(([0; fat16::MAX_PATH_BYTES], 0));
                }
                return Err(ABI_INVALID_ARGUMENT);
            }
            let input = core::str::from_utf8(&path[..offset]).map_err(|_| ABI_INVALID_ARGUMENT)?;
            let runtime = runtime_task(index);
            let cwd_length = usize::from(runtime.cwd_len);
            if cwd_length > fat16::MAX_PATH_BYTES {
                return Err(ABI_INVALID_ARGUMENT);
            }
            let cwd = core::str::from_utf8(&runtime.cwd[..cwd_length])
                .map_err(|_| ABI_INVALID_ARGUMENT)?;
            return fat16::normalize_path(input, cwd).map_err(|_| ABI_INVALID_ARGUMENT);
        }
        if offset == path.len() {
            return Err(ABI_NAME_TOO_LONG);
        }
        path[offset] = byte[0];
    }
    Err(ABI_NAME_TOO_LONG)
}

#[cfg(northstar_fat16_boot)]
fn fat16_error_code(error: fat16::Error<StorageError>) -> i64 {
    match error {
        fat16::Error::InvalidPath => ABI_INVALID_ARGUMENT,
        fat16::Error::InvalidOffset => ABI_INVALID_ARGUMENT,
        fat16::Error::FileNotFound => ABI_FILE_NOT_FOUND,
        fat16::Error::FileExists => ABI_FILE_EXISTS,
        fat16::Error::ReadOnly => ABI_NOT_WRITABLE,
        fat16::Error::NoSpace | fat16::Error::RootDirectoryFull | fat16::Error::DirectoryFull => {
            ABI_NO_SPACE
        }
        fat16::Error::IsDirectory => ABI_IS_DIRECTORY,
        fat16::Error::NotDirectory => ABI_NOT_DIRECTORY,
        fat16::Error::DirectoryNotEmpty => ABI_DIRECTORY_NOT_EMPTY,
        fat16::Error::DirectoryCycle => ABI_DIRECTORY_CYCLE,
        fat16::Error::FileTooLarge => ABI_FILE_TOO_LARGE,
        fat16::Error::DirectoryTooLarge => ABI_READ_TOO_LARGE,
        fat16::Error::DirectoryOutputTooSmall => ABI_READ_TOO_LARGE,
        fat16::Error::WriteTooLarge => ABI_READ_TOO_LARGE,
        fat16::Error::UnsupportedOperation => ABI_UNSUPPORTED,
        fat16::Error::Busy => ABI_BUSY,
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
fn handle_fs_open(index: usize, address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let mut runtime = runtime_task(index);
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
    let volume = match fat16::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let file = match volume.open_file(&mut device, path) {
        Ok(file) => file,
        Err(error) => return fat16_error_code(error),
    };
    match runtime.file_table.open(current_id(), file, false) {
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
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let mut runtime = runtime_task(index);
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    if let Err(error) = runtime.file_table.check_open_available(current_id()) {
        return file_table_error_code(error);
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
    let volume = match fat16::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let file = match volume.create_file(&mut device, path) {
        Ok(file) => file,
        Err(error) => return fat16_error_code(error),
    };
    match runtime.file_table.open(current_id(), file, true) {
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
fn handle_fs_append_open(index: usize, address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let mut runtime = runtime_task(index);
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    if let Err(error) = runtime.file_table.check_open_available(current_id()) {
        return file_table_error_code(error);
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
    let volume = match fat16::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let file = match volume.open_file_for_append(&mut device, path) {
        Ok(file) => file,
        Err(error) => return fat16_error_code(error),
    };
    match runtime.file_table.open_append(current_id(), file) {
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
fn handle_fs_truncate(index: usize, address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    if runtime_task(index).task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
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
    let volume = match fat16::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let file = match volume.open_file(&mut device, path) {
        Ok(file) => file,
        Err(error) => return fat16_error_code(error),
    };
    for runtime_index in 0..MAX_RUNTIME_TASKS {
        if runtime_task(runtime_index).file_table.has_open_file(file) {
            return ABI_BUSY;
        }
    }
    match volume.truncate_file(&mut device, path) {
        Ok(()) => 0,
        Err(error) => fat16_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_chmod(index: usize, address: u64, readonly: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    if runtime_task(index).task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    if readonly > 1 {
        return ABI_INVALID_ARGUMENT;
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
    let volume = match fat16::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let file = match volume.open_file(&mut device, path) {
        Ok(file) => file,
        Err(error) => return fat16_error_code(error),
    };
    for runtime_index in 0..MAX_RUNTIME_TASKS {
        if runtime_task(runtime_index).file_table.has_open_file(file) {
            return ABI_BUSY;
        }
    }
    match volume.set_file_readonly(&mut device, path, readonly != 0) {
        Ok(()) => 0,
        Err(error) => fat16_error_code(error),
    }
}
#[cfg(northstar_fat16_boot)]
fn handle_fs_mkdir(index: usize, address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    if runtime_task(index).task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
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
    let volume = match fat16::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    match volume.create_directory(&mut device, path) {
        Ok(()) => 0,
        Err(error) => fat16_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_mkdirs(index: usize, address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    if runtime_task(index).task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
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
    let volume = match fat16::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    match volume.create_directories(&mut device, path) {
        Ok(()) => 0,
        Err(error) => fat16_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_unlink(index: usize, address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    if runtime_task(index).task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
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
    let volume = match fat16::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let file = match volume.open_file(&mut device, path) {
        Ok(file) => file,
        Err(error) => return fat16_error_code(error),
    };
    for runtime_index in 0..MAX_RUNTIME_TASKS {
        if runtime_task(runtime_index).file_table.has_open_file(file) {
            return ABI_BUSY;
        }
    }
    match volume.unlink_file(&mut device, path) {
        Ok(()) => 0,
        Err(error) => fat16_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_rmdir(index: usize, address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    if runtime_task(index).task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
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
    let volume = match fat16::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    match volume.remove_directory(&mut device, path) {
        Ok(()) => 0,
        Err(error) => fat16_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_remove_tree(index: usize, address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    if runtime_task(index).task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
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
    let volume = match fat16::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    match volume.remove_tree(&mut device, path, |file| {
        (0..MAX_RUNTIME_TASKS)
            .any(|runtime_index| runtime_task(runtime_index).file_table.has_open_file(file))
    }) {
        Ok(()) => 0,
        Err(error) => fat16_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_copy_tree(index: usize, source_address: u64, destination_address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    if runtime_task(index).task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    let (source_bytes, source_len) = match read_user_path(index, source_address) {
        Ok(path) => path,
        Err(error) => return error,
    };
    let (destination_bytes, destination_len) = match read_user_path(index, destination_address) {
        Ok(path) => path,
        Err(error) => return error,
    };
    let source = match core::str::from_utf8(&source_bytes[..source_len]) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
    };
    let destination = match core::str::from_utf8(&destination_bytes[..destination_len]) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
    };
    let sector_count = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    if sector_count == 0 {
        return ABI_IO_ERROR;
    }
    let mut device = AtaFatDisk { sector_count };
    let volume = match fat16::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    match volume.copy_tree(&mut device, source, destination, |file| {
        (0..MAX_RUNTIME_TASKS)
            .any(|runtime_index| runtime_task(runtime_index).file_table.has_open_file(file))
    }) {
        Ok(()) => 0,
        Err(error) => fat16_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_space(index: usize) -> Result<fat16::SpaceInfo, i64> {
    if !os_root_filesystem_authorized(index, current_id()) {
        return Err(ABI_NOT_WRITABLE);
    }
    if runtime_task(index).task_id.get() != current_id() {
        return Err(ABI_BAD_DESCRIPTOR);
    }
    let sector_count = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    if sector_count == 0 {
        return Err(ABI_IO_ERROR);
    }
    let mut device = AtaFatDisk { sector_count };
    let volume = fat16::Volume::mount(&mut device).map_err(fat16_error_code)?;
    volume.free_space(&mut device).map_err(fat16_error_code)
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_rename(index: usize, old_address: u64, new_address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    if runtime_task(index).task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    let (old_bytes, old_len) = match read_user_path(index, old_address) {
        Ok(path) => path,
        Err(error) => return error,
    };
    let (new_bytes, new_len) = match read_user_path(index, new_address) {
        Ok(path) => path,
        Err(error) => return error,
    };
    let old_path = match core::str::from_utf8(&old_bytes[..old_len]) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
    };
    let new_path = match core::str::from_utf8(&new_bytes[..new_len]) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
    };
    let sector_count = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    if sector_count == 0 {
        return ABI_IO_ERROR;
    }
    let mut device = AtaFatDisk { sector_count };
    let volume = match fat16::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    match volume.open_file(&mut device, old_path) {
        Ok(file) => {
            for runtime_index in 0..MAX_RUNTIME_TASKS {
                if runtime_task(runtime_index).file_table.has_open_file(file) {
                    return ABI_BUSY;
                }
            }
        }
        Err(fat16::Error::IsDirectory) => {}
        Err(error) => return fat16_error_code(error),
    }
    match volume.rename_path(&mut device, old_path, new_path) {
        Ok(()) => 0,
        Err(error) => fat16_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_read(index: usize, descriptor: u64, address: u64, requested: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let mut runtime = runtime_task(index);
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    let descriptor_entry = match runtime.file_table.get(current_id(), descriptor) {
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
    let volume = match fat16::Volume::mount(&mut device) {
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
        .set_offset(current_id(), descriptor, next_offset)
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
fn handle_fs_seek(index: usize, descriptor: u64, requested_offset: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let mut runtime = runtime_task(index);
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    let Ok(offset) = usize::try_from(requested_offset) else {
        return ABI_INVALID_ARGUMENT;
    };
    match runtime
        .file_table
        .set_offset(current_id(), descriptor, offset)
    {
        Ok(()) => {
            unsafe {
                addr_of_mut!(RUNTIME_TASKS)
                    .cast::<RuntimeTask>()
                    .add(index)
                    .write(runtime);
            }
            offset as i64
        }
        Err(TableError::OffsetOutOfRange) => ABI_INVALID_ARGUMENT,
        Err(error) => file_table_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_pread(
    index: usize,
    descriptor: u64,
    requested_offset: u64,
    address: u64,
    requested: u64,
) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let runtime = runtime_task(index);
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    let descriptor_entry = match runtime.file_table.get(current_id(), descriptor) {
        Ok(entry) => entry,
        Err(error) => return file_table_error_code(error),
    };
    if descriptor_entry.writable {
        return ABI_NOT_WRITABLE;
    }
    let Ok(offset) = usize::try_from(requested_offset) else {
        return ABI_INVALID_ARGUMENT;
    };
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
    let volume = match fat16::Volume::mount(&mut device) {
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
fn handle_fs_pwrite(
    index: usize,
    descriptor: u64,
    requested_offset: u64,
    address: u64,
    requested: u64,
) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let mut runtime = runtime_task(index);
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    let descriptor_entry = match runtime.file_table.get(current_id(), descriptor) {
        Ok(entry) => entry,
        Err(error) => return file_table_error_code(error),
    };
    if !descriptor_entry.writable {
        return ABI_NOT_WRITABLE;
    }
    let Ok(offset) = usize::try_from(requested_offset) else {
        return ABI_INVALID_ARGUMENT;
    };
    let count = match file_abi::checked_write_count(requested) {
        Ok(count) => count,
        Err(error) => return file_table_error_code(error),
    };
    if offset > descriptor_entry.file.len() {
        return ABI_INVALID_ARGUMENT;
    }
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
    if offset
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
    let volume = match fat16::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let mut file = descriptor_entry.file;
    let amount =
        match volume.write_file_positioned(&mut device, &mut file, offset, &scratch[..count]) {
            Ok(amount) => amount,
            Err(error) => return fat16_error_code(error),
        };
    if runtime
        .file_table
        .complete_positioned_write(current_id(), descriptor, file)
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
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let mut runtime = runtime_task(index);
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    let descriptor_entry = match runtime.file_table.get(current_id(), descriptor) {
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
    let append_offset = descriptor_entry.file.len();
    if append_offset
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
    let volume = match fat16::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let mut file = descriptor_entry.file;
    let amount =
        match volume.write_file_at(&mut device, &mut file, append_offset, &scratch[..count]) {
            Ok(amount) => amount,
            Err(error) => return fat16_error_code(error),
        };
    let Some(next_offset) = append_offset.checked_add(amount) else {
        return ABI_IO_ERROR;
    };
    if runtime
        .file_table
        .complete_write(current_id(), descriptor, file, next_offset)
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
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let mut runtime = runtime_task(index);
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    match runtime.file_table.close(current_id(), descriptor) {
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
fn handle_fs_list(index: usize, address: u64, requested_entries: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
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
    let volume = match fat16::Volume::mount(&mut device) {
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
fn handle_fs_readdir(
    index: usize,
    path_address: u64,
    output_address: u64,
    requested: u64,
    cursor: u64,
) -> Result<(i64, u64), i64> {
    if !os_root_filesystem_authorized(index, current_id()) {
        return Err(ABI_NOT_WRITABLE);
    }
    let Ok(requested) = usize::try_from(requested) else {
        return Err(ABI_READ_TOO_LARGE);
    };
    if requested == 0 || requested > MAX_FS_LIST_ENTRIES {
        return Err(ABI_READ_TOO_LARGE);
    }
    let Ok(cursor) = usize::try_from(cursor) else {
        return Err(ABI_READ_TOO_LARGE);
    };
    let Some(output_length) = requested.checked_mul(size_of::<fat16::DirectoryEntry>()) else {
        return Err(ABI_READ_TOO_LARGE);
    };
    if !user_range_is_accessible(index, output_address, output_length, true) {
        return Err(ABI_BAD_ADDRESS);
    }
    let (path_bytes, path_len) = match read_user_directory_path(index, path_address) {
        Ok(path) => path,
        Err(error) => return Err(error),
    };
    let path = match core::str::from_utf8(&path_bytes[..path_len]) {
        Ok(path) => path,
        Err(_) => return Err(ABI_INVALID_ARGUMENT),
    };
    let sector_count = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    if sector_count == 0 {
        return Err(ABI_IO_ERROR);
    }
    let mut device = AtaFatDisk { sector_count };
    let volume = fat16::Volume::mount(&mut device).map_err(fat16_error_code)?;
    let entries = unsafe { &mut *addr_of_mut!(FAT16_DIRECTORY_LIST_SCRATCH) };
    let page = volume
        .list_directory_page(&mut device, path, cursor, &mut entries[..requested])
        .map_err(fat16_error_code)?;
    let byte_length = page.count * size_of::<fat16::DirectoryEntry>();
    let bytes = unsafe { core::slice::from_raw_parts(entries.as_ptr().cast::<u8>(), byte_length) };
    if !copy_to_user(index, output_address, bytes) {
        return Err(ABI_BAD_ADDRESS);
    }
    Ok((page.count as i64, page.next_cursor as u64))
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_readdir_long(
    index: usize,
    path_address: u64,
    output_address: u64,
    requested: u64,
    cursor: u64,
) -> Result<(i64, u64), i64> {
    if !os_root_filesystem_authorized(index, current_id()) {
        return Err(ABI_NOT_WRITABLE);
    }
    let requested = usize::try_from(requested).map_err(|_| ABI_READ_TOO_LARGE)?;
    if requested == 0 || requested > MAX_FS_LIST_ENTRIES {
        return Err(ABI_READ_TOO_LARGE);
    }
    let cursor = usize::try_from(cursor).map_err(|_| ABI_READ_TOO_LARGE)?;
    let output_length = requested
        .checked_mul(size_of::<fat16::LongDirectoryEntry>())
        .ok_or(ABI_READ_TOO_LARGE)?;
    if !user_range_is_accessible(index, output_address, output_length, true) {
        return Err(ABI_BAD_ADDRESS);
    }
    let (path_bytes, path_len) = read_user_directory_path(index, path_address)?;
    let path = core::str::from_utf8(&path_bytes[..path_len]).map_err(|_| ABI_INVALID_ARGUMENT)?;
    let sector_count = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    if sector_count == 0 {
        return Err(ABI_IO_ERROR);
    }
    let mut device = AtaFatDisk { sector_count };
    let volume = fat16::Volume::mount(&mut device).map_err(fat16_error_code)?;
    let entries = unsafe { &mut *addr_of_mut!(FAT16_LONG_DIRECTORY_LIST_SCRATCH) };
    let page = volume
        .list_directory_long_page(&mut device, path, cursor, &mut entries[..requested])
        .map_err(fat16_error_code)?;
    let byte_length = page.count * size_of::<fat16::LongDirectoryEntry>();
    let bytes = unsafe { core::slice::from_raw_parts(entries.as_ptr().cast::<u8>(), byte_length) };
    if !copy_to_user(index, output_address, bytes) {
        return Err(ABI_BAD_ADDRESS);
    }
    Ok((page.count as i64, page.next_cursor as u64))
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_readdir_unicode(
    index: usize,
    path_address: u64,
    output_address: u64,
    requested: u64,
    cursor: u64,
) -> Result<(i64, u64), i64> {
    if !os_root_filesystem_authorized(index, current_id()) {
        return Err(ABI_NOT_WRITABLE);
    }
    let requested = usize::try_from(requested).map_err(|_| ABI_READ_TOO_LARGE)?;
    if requested == 0 || requested > MAX_FS_LIST_ENTRIES {
        return Err(ABI_READ_TOO_LARGE);
    }
    let cursor = usize::try_from(cursor).map_err(|_| ABI_READ_TOO_LARGE)?;
    let output_length = requested
        .checked_mul(size_of::<fat16::UnicodeLongDirectoryEntry>())
        .ok_or(ABI_READ_TOO_LARGE)?;
    if !user_range_is_accessible(index, output_address, output_length, true) {
        return Err(ABI_BAD_ADDRESS);
    }
    let (path_bytes, path_len) = read_user_directory_path(index, path_address)?;
    let path = core::str::from_utf8(&path_bytes[..path_len]).map_err(|_| ABI_INVALID_ARGUMENT)?;
    let sector_count = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    if sector_count == 0 {
        return Err(ABI_IO_ERROR);
    }
    let mut device = AtaFatDisk { sector_count };
    let volume = fat16::Volume::mount(&mut device).map_err(fat16_error_code)?;
    let entries = unsafe { &mut *addr_of_mut!(FAT16_UNICODE_DIRECTORY_LIST_SCRATCH) };
    let page = volume
        .list_directory_unicode_page(&mut device, path, cursor, &mut entries[..requested])
        .map_err(fat16_error_code)?;
    let record_size = size_of::<fat16::UnicodeLongDirectoryEntry>();
    let mut serialized = [0u8; size_of::<fat16::UnicodeLongDirectoryEntry>()];
    for (entry_index, entry) in entries[..page.count].iter().enumerate() {
        if !fat32_user_abi::serialize_unicode_directory_entry(entry, &mut serialized) {
            return Err(ABI_IO_ERROR);
        }
        let offset = entry_index
            .checked_mul(record_size)
            .ok_or(ABI_BAD_ADDRESS)?;
        let offset = u64::try_from(offset).map_err(|_| ABI_BAD_ADDRESS)?;
        let destination = output_address.checked_add(offset).ok_or(ABI_BAD_ADDRESS)?;
        if !copy_to_user(index, destination, &serialized) {
            return Err(ABI_BAD_ADDRESS);
        }
    }
    Ok((page.count as i64, page.next_cursor as u64))
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_stat(index: usize, path_address: u64, output_address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let output_length = size_of::<fat16::DirectoryEntry>();
    if !user_range_is_accessible(index, output_address, output_length, true) {
        return ABI_BAD_ADDRESS;
    }
    let (path_bytes, path_len) = match read_user_directory_path(index, path_address) {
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
    let volume = match fat16::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let metadata = match volume.stat_path(&mut device, path) {
        Ok(metadata) => metadata,
        Err(error) => return fat16_error_code(error),
    };
    let bytes = unsafe {
        core::slice::from_raw_parts(
            (&metadata as *const fat16::DirectoryEntry).cast::<u8>(),
            output_length,
        )
    };
    if !copy_to_user(index, output_address, bytes) {
        return ABI_BAD_ADDRESS;
    }
    0
}

#[cfg(northstar_fat16_boot)]
#[inline(never)]
fn handle_fat32_stat(index: usize, path_address: u64, output_address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let output_length = size_of::<fat16::DirectoryEntry>();
    if !user_range_is_accessible(index, output_address, output_length, true) {
        return ABI_BAD_ADDRESS;
    }
    let (path_bytes, path_len) = match read_user_directory_path(index, path_address) {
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
    let volume = match fat16::fat32::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(fat16::Error::NotFat32) => return ABI_FILE_NOT_FOUND,
        Err(error) => return fat16_error_code(error),
    };
    let metadata = match volume.stat_path(&mut device, path) {
        Ok(metadata) => metadata,
        Err(error) => return fat16_error_code(error),
    };
    let bytes = unsafe {
        core::slice::from_raw_parts(
            (&metadata as *const fat16::DirectoryEntry).cast::<u8>(),
            output_length,
        )
    };
    if !copy_to_user(index, output_address, bytes) {
        return ABI_BAD_ADDRESS;
    }
    0
}

#[cfg(northstar_fat16_boot)]
#[inline(never)]
fn handle_fat32_pread(
    index: usize,
    path_address: u64,
    requested_offset: u64,
    output_address: u64,
    requested: u64,
) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let Some(count) = fat32_user_abi::checked_read_length(requested) else {
        return ABI_READ_TOO_LARGE;
    };
    let Ok(offset) = usize::try_from(requested_offset) else {
        return ABI_INVALID_ARGUMENT;
    };
    if !user_range_is_accessible(index, output_address, count, true) {
        return ABI_BAD_ADDRESS;
    }
    let (path_bytes, path_len) = match read_user_path(index, path_address) {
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
    let volume = match fat16::fat32::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let scratch = unsafe { &mut *addr_of_mut!(FAT16_READ_SCRATCH) };
    let amount = match volume.read_file_at(&mut device, path, offset, &mut scratch[..count]) {
        Ok(amount) => amount,
        Err(error) => return fat16_error_code(error),
    };
    if !copy_to_user(index, output_address, &scratch[..amount]) {
        return ABI_BAD_ADDRESS;
    }
    amount as i64
}

#[cfg(northstar_fat16_boot)]
#[inline(never)]
fn handle_fat32_readdir_unicode(
    index: usize,
    path_address: u64,
    output_address: u64,
    requested: u64,
    cursor: u64,
) -> Result<(i64, u64), i64> {
    if !os_root_filesystem_authorized(index, current_id()) {
        return Err(ABI_NOT_WRITABLE);
    }
    let (requested, cursor, output_length) = fat32_user_abi::checked_directory_request(
        requested,
        cursor,
        size_of::<fat16::UnicodeLongDirectoryEntry>(),
    )
    .ok_or(ABI_READ_TOO_LARGE)?;
    if !user_range_is_accessible(index, output_address, output_length, true) {
        return Err(ABI_BAD_ADDRESS);
    }
    let (path_bytes, path_len) = read_user_directory_path(index, path_address)?;
    let path = core::str::from_utf8(&path_bytes[..path_len]).map_err(|_| ABI_INVALID_ARGUMENT)?;
    let sector_count = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    if sector_count == 0 {
        return Err(ABI_IO_ERROR);
    }
    let mut device = AtaFatDisk { sector_count };
    let volume = fat16::fat32::Volume::mount(&mut device).map_err(fat16_error_code)?;
    let entries = unsafe { &mut *addr_of_mut!(FAT16_UNICODE_DIRECTORY_LIST_SCRATCH) };
    let page = volume
        .list_directory_unicode_page(&mut device, path, cursor, &mut entries[..requested])
        .map_err(fat16_error_code)?;
    let record_size = size_of::<fat16::UnicodeLongDirectoryEntry>();
    let mut serialized = [0u8; size_of::<fat16::UnicodeLongDirectoryEntry>()];
    for (entry_index, entry) in entries[..page.count].iter().enumerate() {
        if !fat32_user_abi::serialize_unicode_directory_entry(entry, &mut serialized) {
            return Err(ABI_IO_ERROR);
        }
        let offset = entry_index
            .checked_mul(record_size)
            .ok_or(ABI_BAD_ADDRESS)?;
        let offset = u64::try_from(offset).map_err(|_| ABI_BAD_ADDRESS)?;
        let destination = output_address.checked_add(offset).ok_or(ABI_BAD_ADDRESS)?;
        if !copy_to_user(index, destination, &serialized) {
            return Err(ABI_BAD_ADDRESS);
        }
    }
    Ok((page.count as i64, page.next_cursor as u64))
}

#[cfg(northstar_fat16_boot)]
#[inline(never)]
fn handle_fat32_create(index: usize, path_address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let (path_bytes, path_len) = match read_user_path(index, path_address) {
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
    let volume = match fat16::fat32::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    match volume.create_file(&mut device, path) {
        Ok(()) => 0,
        Err(error) => fat16_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
#[inline(never)]
fn handle_fat32_unlink(index: usize, path_address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let (path_bytes, path_len) = match read_user_path(index, path_address) {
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
    let volume = match fat16::fat32::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    match volume.unlink_file(&mut device, path) {
        Ok(()) => 0,
        Err(error) => fat16_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
#[inline(never)]
fn handle_fat32_mkdir(index: usize, path_address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let (path_bytes, path_len) = match read_user_path(index, path_address) {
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
    let volume = match fat16::fat32::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    match volume.create_directories(&mut device, path) {
        Ok(()) => 0,
        Err(error) => fat16_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
#[inline(never)]
fn handle_fat32_rmdir(index: usize, path_address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let (raw_path_bytes, raw_path_len) = match read_user_raw_path(index, path_address) {
        Ok(path) => path,
        Err(error) => return error,
    };
    let input = match core::str::from_utf8(&raw_path_bytes[..raw_path_len]) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
    };
    if input
        .split('/')
        .any(|component| component == "." || component == "..")
    {
        return ABI_INVALID_ARGUMENT;
    }
    let runtime = runtime_task(index);
    let cwd_length = usize::from(runtime.cwd_len);
    if cwd_length > fat16::MAX_PATH_BYTES {
        return ABI_INVALID_ARGUMENT;
    }
    let cwd = match core::str::from_utf8(&runtime.cwd[..cwd_length]) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
    };
    let (path_bytes, path_len) = match fat16::normalize_path(input, cwd) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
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
    let volume = match fat16::fat32::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    match volume.remove_directory(&mut device, path) {
        Ok(()) => 0,
        Err(error) => fat16_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
#[inline(never)]
fn handle_fat32_remove_tree(index: usize, path_address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let (raw_path_bytes, raw_path_len) = match read_user_raw_path(index, path_address) {
        Ok(path) => path,
        Err(error) => return error,
    };
    let input = match core::str::from_utf8(&raw_path_bytes[..raw_path_len]) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
    };
    if input
        .split('/')
        .any(|component| component == "." || component == "..")
    {
        return ABI_INVALID_ARGUMENT;
    }
    let runtime = runtime_task(index);
    let cwd_length = usize::from(runtime.cwd_len);
    if cwd_length > fat16::MAX_PATH_BYTES {
        return ABI_INVALID_ARGUMENT;
    }
    let cwd = match core::str::from_utf8(&runtime.cwd[..cwd_length]) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
    };
    let (path_bytes, path_len) = match fat16::normalize_path(input, cwd) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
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
    let volume = match fat16::fat32::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    match volume.remove_tree(&mut device, path) {
        Ok(()) => 0,
        Err(error) => fat16_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
#[inline(never)]
fn handle_fat32_rename(index: usize, old_address: u64, new_address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    if runtime_task(index).task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    let (old_raw, old_raw_len) = match read_user_raw_path(index, old_address) {
        Ok(path) => path,
        Err(error) => return error,
    };
    let (new_raw, new_raw_len) = match read_user_raw_path(index, new_address) {
        Ok(path) => path,
        Err(error) => return error,
    };
    let old_input = match core::str::from_utf8(&old_raw[..old_raw_len]) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
    };
    let new_input = match core::str::from_utf8(&new_raw[..new_raw_len]) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
    };
    let runtime = runtime_task(index);
    let cwd_length = usize::from(runtime.cwd_len);
    if cwd_length > fat16::MAX_PATH_BYTES {
        return ABI_INVALID_ARGUMENT;
    }
    let cwd = match core::str::from_utf8(&runtime.cwd[..cwd_length]) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
    };
    let (old_path_bytes, old_path_len) = match fat16::normalize_path(old_input, cwd) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
    };
    let (new_path_bytes, new_path_len) = match fat16::normalize_path(new_input, cwd) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
    };
    if old_path_len == 0 || new_path_len == 0 {
        return ABI_INVALID_ARGUMENT;
    }
    let old_path = match core::str::from_utf8(&old_path_bytes[..old_path_len]) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
    };
    let new_path = match core::str::from_utf8(&new_path_bytes[..new_path_len]) {
        Ok(path) => path,
        Err(_) => return ABI_INVALID_ARGUMENT,
    };
    let sector_count = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    if sector_count == 0 {
        return ABI_IO_ERROR;
    }
    let mut device = AtaFatDisk { sector_count };
    let volume = match fat16::fat32::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    match volume.rename_path(&mut device, old_path, new_path) {
        Ok(()) => 0,
        Err(error) => fat16_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
#[inline(never)]
fn handle_fat32_pwrite(
    index: usize,
    path_address: u64,
    requested_offset: u64,
    input_address: u64,
    requested: u64,
) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let Some(count) = fat32_user_abi::checked_write_length(requested) else {
        return ABI_READ_TOO_LARGE;
    };
    let Ok(offset) = usize::try_from(requested_offset) else {
        return ABI_INVALID_ARGUMENT;
    };
    if !user_range_is_accessible(index, input_address, count, false) {
        return ABI_BAD_ADDRESS;
    }
    let scratch = unsafe { &mut *addr_of_mut!(FAT16_WRITE_SCRATCH) };
    if !copy_from_user(index, input_address, &mut scratch[..count]) {
        return ABI_BAD_ADDRESS;
    }
    let (path_bytes, path_len) = match read_user_path(index, path_address) {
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
    let volume = match fat16::fat32::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    match volume.write_file_at(&mut device, path, offset, &scratch[..count]) {
        Ok(amount) => amount as i64,
        Err(error) => fat16_error_code(error),
    }
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_chdir(index: usize, path_address: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let mut runtime = runtime_task(index);
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    let (path_bytes, path_len) = match read_user_directory_path(index, path_address) {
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
    let volume = match fat16::Volume::mount(&mut device) {
        Ok(volume) => volume,
        Err(error) => return fat16_error_code(error),
    };
    let metadata = match volume.stat_path(&mut device, path) {
        Ok(metadata) => metadata,
        Err(error) => return fat16_error_code(error),
    };
    if metadata.attributes & 0x10 == 0 {
        return ABI_NOT_DIRECTORY;
    }
    runtime.cwd = [0; fat16::MAX_PATH_BYTES];
    runtime.cwd[..path_len].copy_from_slice(&path_bytes[..path_len]);
    runtime.cwd_len = path_len as u16;
    unsafe {
        addr_of_mut!(RUNTIME_TASKS)
            .cast::<RuntimeTask>()
            .add(index)
            .write(runtime);
    }
    0
}

#[cfg(northstar_fat16_boot)]
fn handle_fs_getcwd(index: usize, address: u64, capacity: u64) -> i64 {
    if !os_root_filesystem_authorized(index, current_id()) {
        return ABI_NOT_WRITABLE;
    }
    let runtime = runtime_task(index);
    if runtime.task_id.get() != current_id() {
        return ABI_BAD_DESCRIPTOR;
    }
    let cwd_length = usize::from(runtime.cwd_len);
    if cwd_length > fat16::MAX_PATH_BYTES {
        return ABI_INVALID_ARGUMENT;
    }
    let output_length = cwd_length + 2;
    if usize::try_from(capacity).map_or(true, |value| value < output_length) {
        return ABI_READ_TOO_LARGE;
    }
    if !user_range_is_accessible(index, address, output_length, true) {
        return ABI_BAD_ADDRESS;
    }
    let mut output = [0u8; fat16::MAX_PATH_INPUT_BYTES + 1];
    output[0] = b'/';
    output[1..1 + cwd_length].copy_from_slice(&runtime.cwd[..cwd_length]);
    output[output_length - 1] = 0;
    if !copy_to_user(index, address, &output[..output_length]) {
        return ABI_BAD_ADDRESS;
    }
    (output_length - 1) as i64
}

#[cfg(northstar_fat16_boot)]
fn load_fat16_child_image(path: &str) -> Result<LoadedImage, i64> {
    let sector_count = unsafe { addr_of!(FAT16_DEVICE_SECTORS).read() };
    if sector_count == 0 {
        return Err(ABI_IO_ERROR);
    }
    let mut device = AtaFatDisk { sector_count };
    let volume = fat16::Volume::mount(&mut device).map_err(fat16_error_code)?;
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
    if !allocate_owned_contiguous_frames(&mut owned_frames, FAT16_CHILD_KERNEL_STACK_PAGES) {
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
    let argument_virtual_address = USER_STACK_TOP.saturating_sub(argument_length as u64);
    let initial_user_rsp = (argument_virtual_address & !0xf).saturating_sub(8);
    if argument_virtual_address < USER_STACK_PAGE || initial_user_rsp < USER_STACK_PAGE + 8 {
        let _ = release_owned_frames(&mut owned_frames);
        return Err(ABI_ARGUMENT_LIST_TOO_LONG);
    }
    if argument_length != 0 {
        unsafe {
            copy_nonoverlapping(
                arguments.as_ptr(),
                (stack_frame + PAGE_SIZE as u64 - argument_length as u64) as *mut u8,
                argument_length,
            );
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
    let task_id = match dispatch_from_trap(
        kernel,
        parent_task_id.get(),
        Syscall::SpawnChildTask {
            job_id: parent_task_id.get() as u64,
            run_id: 1,
            session_id: 1,
        },
    ) {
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
            record.parent_task == Some(parent_task_id)
                && record.principal_id == parent_principal.unwrap_or(ROOT_PRINCIPAL_ID)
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
        heap_reclaimed: [false; MAX_DEMAND_PAGES],
        kernel_stack_top: kernel_stack + (FAT16_CHILD_KERNEL_STACK_PAGES * PAGE_SIZE) as u64,
        user_entry: loaded.entry,
        saved_frame: core::ptr::null_mut(),
        dynamic_child: true,
        cwd: runtimes[parent_index].cwd,
        cwd_len: runtimes[parent_index].cwd_len,
        #[cfg(northstar_fat16_boot)]
        http_get_network_capability: parent_index == 0 && path.eq_ignore_ascii_case("HTTPGET.ELF"),
        #[cfg(northstar_fat16_boot)]
        http_serve_network_capability: parent_index == 0 && path.eq_ignore_ascii_case("HTTPD.ELF"),
        fault_record: None,
        owned_frames,
        mmap_state: MmapState::empty(),
        mmap_page_table_frame: 0,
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
        (*frame).rsp = initial_user_rsp;
        (*frame).rdi = if argument_length == 0 {
            0
        } else {
            argument_virtual_address
        };
        (*frame).rsi = argument_length as u64;
        (*frame).rdx = task_id.get() as u64;
        let mut child = runtime_task(child_slot);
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
    let free_after = frame_allocator_mut().free_count();
    serial_write(b"NORTHSTAR_PROCESS_SPAWNED task=");
    serial_write_u32(task_id.get());
    serial_write(b" parent=");
    serial_write_u32(parent_task_id.get());
    serial_write(b" source=fat16_root pages=");
    serial_write_u32(loaded.page_count as u32);
    serial_write(b" arguments=");
    serial_write_u32(argument_length as u32);
    serial_write(b" fd_table=empty frames=");
    serial_write_u32((free_count_before - free_after) as u32);
    serial_write(b" principal=OS_ROOT\r\n");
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
    let mut runtime = runtime_task(index);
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
    #[cfg(northstar_fat16_boot)]
    let a_frame_count = PAGE_TABLE_FRAME_COUNT
        + loaded.page_count
        + if cfg!(any(northstar_fat16_process_test, northstar_serial_shell)) {
            2
        } else {
            1
        };
    #[cfg(all(not(northstar_fat16_boot), northstar_user_fault_test))]
    let a_frame_count = PAGE_TABLE_FRAME_COUNT + loaded.page_count + 1;
    #[cfg(all(not(northstar_fat16_boot), northstar_anon_reclaim_test))]
    let a_frame_count = PAGE_TABLE_FRAME_COUNT + loaded.page_count + 1;
    #[cfg(all(not(northstar_fat16_boot), northstar_process_lifecycle_test))]
    let a_frame_count = PAGE_TABLE_FRAME_COUNT + loaded.page_count + 1;
    #[cfg(all(not(northstar_fat16_boot), northstar_mmap_protection_test))]
    let a_frame_count =
        PAGE_TABLE_FRAME_COUNT + loaded.page_count + 1 + MMAP_PROTECTION_TEST_KERNEL_STACK_PAGES;
    #[cfg(all(
        not(northstar_fat16_boot),
        not(northstar_user_fault_test),
        not(northstar_anon_reclaim_test),
        not(northstar_process_lifecycle_test),
        not(northstar_mmap_protection_test)
    ))]
    let a_frame_count = PAGE_TABLE_FRAME_COUNT + loaded.page_count + 2;
    if allocate_owned_frames(&mut a_frames, a_frame_count).is_err() {
        return false;
    }
    #[cfg(northstar_fat16_boot)]
    if !allocate_owned_contiguous_frames(&mut a_frames, PROCESS_KERNEL_STACK_PAGES) {
        let _ = release_owned_frames(&mut a_frames);
        return false;
    }
    #[cfg(all(not(northstar_fat16_boot), northstar_user_fault_test))]
    if !allocate_owned_contiguous_frames(&mut a_frames, USER_FAULT_TEST_KERNEL_STACK_PAGES) {
        let _ = release_owned_frames(&mut a_frames);
        return false;
    }
    #[cfg(all(not(northstar_fat16_boot), northstar_anon_reclaim_test))]
    if !allocate_owned_contiguous_frames(&mut a_frames, ANON_RECLAIM_TEST_KERNEL_STACK_PAGES) {
        let _ = release_owned_frames(&mut a_frames);
        return false;
    }
    #[cfg(all(not(northstar_fat16_boot), northstar_process_lifecycle_test))]
    if !allocate_owned_contiguous_frames(&mut a_frames, PROCESS_LIFECYCLE_TEST_KERNEL_STACK_PAGES) {
        let _ = release_owned_frames(&mut a_frames);
        return false;
    }
    #[cfg(all(not(northstar_fat16_boot), northstar_mmap_protection_test))]
    if !allocate_owned_contiguous_frames(&mut a_frames, MMAP_PROTECTION_TEST_KERNEL_STACK_PAGES) {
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
    #[cfg(northstar_fat16_boot)]
    let a_kernel_stack_top =
        a_frames.addresses[a_kernel_stack_index] + (PROCESS_KERNEL_STACK_PAGES * PAGE_SIZE) as u64;
    #[cfg(all(not(northstar_fat16_boot), northstar_user_fault_test))]
    let a_kernel_stack_top = a_frames.addresses[a_kernel_stack_index]
        + (USER_FAULT_TEST_KERNEL_STACK_PAGES * PAGE_SIZE) as u64;
    #[cfg(all(not(northstar_fat16_boot), northstar_anon_reclaim_test))]
    let a_kernel_stack_top = a_frames.addresses[a_kernel_stack_index]
        + (ANON_RECLAIM_TEST_KERNEL_STACK_PAGES * PAGE_SIZE) as u64;
    #[cfg(all(not(northstar_fat16_boot), northstar_process_lifecycle_test))]
    let a_kernel_stack_top = a_frames.addresses[a_kernel_stack_index]
        + (PROCESS_LIFECYCLE_TEST_KERNEL_STACK_PAGES * PAGE_SIZE) as u64;
    #[cfg(all(not(northstar_fat16_boot), northstar_mmap_protection_test))]
    let a_kernel_stack_top = a_frames.addresses[a_kernel_stack_index]
        + (MMAP_PROTECTION_TEST_KERNEL_STACK_PAGES * PAGE_SIZE) as u64;
    #[cfg(all(
        not(northstar_fat16_boot),
        not(northstar_user_fault_test),
        not(northstar_anon_reclaim_test),
        not(northstar_process_lifecycle_test),
        not(northstar_mmap_protection_test)
    ))]
    let a_kernel_stack_top = a_frames.addresses[a_kernel_stack_index] + PAGE_SIZE as u64;

    #[cfg(any(
        northstar_process_lifecycle_test,
        northstar_user_fault_test,
        northstar_demand_paging_test,
        northstar_brk_test
    ))]
    let b_free_before = frame_allocator_mut().free_count();
    let mut b_frames = EMPTY_OWNED_FRAMES;
    #[cfg(northstar_fat16_boot)]
    let b_frame_count = PAGE_TABLE_FRAME_COUNT + 3;
    #[cfg(all(not(northstar_fat16_boot), northstar_user_fault_test))]
    let b_frame_count = PAGE_TABLE_FRAME_COUNT + 3;
    #[cfg(all(not(northstar_fat16_boot), northstar_anon_reclaim_test))]
    let b_frame_count = PAGE_TABLE_FRAME_COUNT + 3;
    #[cfg(all(not(northstar_fat16_boot), northstar_process_lifecycle_test))]
    let b_frame_count = PAGE_TABLE_FRAME_COUNT + 3;
    #[cfg(all(not(northstar_fat16_boot), northstar_mmap_protection_test))]
    let b_frame_count = PAGE_TABLE_FRAME_COUNT + 3 + MMAP_PROTECTION_TEST_KERNEL_STACK_PAGES;
    #[cfg(all(
        not(northstar_fat16_boot),
        not(northstar_user_fault_test),
        not(northstar_anon_reclaim_test),
        not(northstar_process_lifecycle_test),
        not(northstar_mmap_protection_test)
    ))]
    let b_frame_count = PAGE_TABLE_FRAME_COUNT + 4;
    if allocate_owned_frames(&mut b_frames, b_frame_count).is_err() {
        release_owned_frames(&mut a_frames);
        return false;
    }
    #[cfg(all(not(northstar_fat16_boot), northstar_user_fault_test))]
    if !allocate_owned_contiguous_frames(&mut b_frames, USER_FAULT_TEST_KERNEL_STACK_PAGES) {
        let _ = release_owned_frames(&mut b_frames);
        let _ = release_owned_frames(&mut a_frames);
        return false;
    }
    #[cfg(northstar_fat16_boot)]
    if !allocate_owned_contiguous_frames(&mut b_frames, PROCESS_KERNEL_STACK_PAGES) {
        let _ = release_owned_frames(&mut b_frames);
        let _ = release_owned_frames(&mut a_frames);
        return false;
    }
    #[cfg(all(not(northstar_fat16_boot), northstar_anon_reclaim_test))]
    if !allocate_owned_contiguous_frames(&mut b_frames, ANON_RECLAIM_TEST_KERNEL_STACK_PAGES) {
        let _ = release_owned_frames(&mut b_frames);
        let _ = release_owned_frames(&mut a_frames);
        return false;
    }
    #[cfg(all(not(northstar_fat16_boot), northstar_process_lifecycle_test))]
    if !allocate_owned_contiguous_frames(&mut b_frames, PROCESS_LIFECYCLE_TEST_KERNEL_STACK_PAGES) {
        let _ = release_owned_frames(&mut b_frames);
        let _ = release_owned_frames(&mut a_frames);
        return false;
    }
    #[cfg(all(not(northstar_fat16_boot), northstar_mmap_protection_test))]
    if !allocate_owned_contiguous_frames(&mut b_frames, MMAP_PROTECTION_TEST_KERNEL_STACK_PAGES) {
        let _ = release_owned_frames(&mut b_frames);
        let _ = release_owned_frames(&mut a_frames);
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
    if !user_stack_guard_layout_valid(a_pt) || !user_stack_guard_layout_valid(b_pt) {
        release_owned_frames(&mut b_frames);
        release_owned_frames(&mut a_frames);
        return false;
    }
    #[cfg(northstar_fat16_boot)]
    let b_kernel_stack_top = b_frames.addresses[PAGE_TABLE_FRAME_COUNT + 3]
        + (PROCESS_KERNEL_STACK_PAGES * PAGE_SIZE) as u64;
    #[cfg(all(not(northstar_fat16_boot), northstar_user_fault_test))]
    let b_kernel_stack_top = b_frames.addresses[PAGE_TABLE_FRAME_COUNT + 3]
        + (USER_FAULT_TEST_KERNEL_STACK_PAGES * PAGE_SIZE) as u64;
    #[cfg(all(not(northstar_fat16_boot), northstar_anon_reclaim_test))]
    let b_kernel_stack_top = b_frames.addresses[PAGE_TABLE_FRAME_COUNT + 3]
        + (ANON_RECLAIM_TEST_KERNEL_STACK_PAGES * PAGE_SIZE) as u64;
    #[cfg(all(not(northstar_fat16_boot), northstar_process_lifecycle_test))]
    let b_kernel_stack_top = b_frames.addresses[PAGE_TABLE_FRAME_COUNT + 3]
        + (PROCESS_LIFECYCLE_TEST_KERNEL_STACK_PAGES * PAGE_SIZE) as u64;
    #[cfg(all(not(northstar_fat16_boot), northstar_mmap_protection_test))]
    let b_kernel_stack_top = b_frames.addresses[PAGE_TABLE_FRAME_COUNT + 3]
        + (MMAP_PROTECTION_TEST_KERNEL_STACK_PAGES * PAGE_SIZE) as u64;
    #[cfg(all(
        not(northstar_fat16_boot),
        not(northstar_user_fault_test),
        not(northstar_anon_reclaim_test),
        not(northstar_process_lifecycle_test),
        not(northstar_mmap_protection_test)
    ))]
    let b_kernel_stack_top = b_frames.addresses[PAGE_TABLE_FRAME_COUNT + 3] + PAGE_SIZE as u64;
    let Some(a_code_index) = loaded.mappings[..loaded.page_count]
        .iter()
        .find(|mapping| {
            mapping.flags & PF_X != 0
                && loaded.entry >= mapping.virtual_address
                && loaded.entry - mapping.virtual_address < PAGE_SIZE as u64
        })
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
                heap_reclaimed: [false; MAX_DEMAND_PAGES],
                kernel_stack_top: a_kernel_stack_top,
                user_entry: loaded.entry,
                saved_frame: core::ptr::null_mut(),
                dynamic_child: false,
                cwd: [0; fat16::MAX_PATH_BYTES],
                cwd_len: 0,
                #[cfg(northstar_fat16_boot)]
                http_get_network_capability: false,
                fault_record: None,
                owned_frames: a_frames,
                mmap_state: MmapState::empty(),
                mmap_page_table_frame: 0,
                #[cfg(northstar_fat16_boot)]
                file_table: FileTable::EMPTY,
                #[cfg(any(
                    northstar_process_lifecycle_test,
                    northstar_user_fault_test,
                    northstar_demand_paging_test,
                    northstar_brk_test
                ))]
                free_count_before_allocation: a_free_before,
                #[cfg(northstar_fat16_boot)]
                http_serve_network_capability: false,
            },
            RuntimeTask {
                task_id: task_b,
                cr3: b_cr3,
                heap_break: USER_HEAP_START,
                heap_frames: [0; MAX_DEMAND_PAGES],
                heap_reclaimed: [false; MAX_DEMAND_PAGES],
                kernel_stack_top: b_kernel_stack_top,
                user_entry: USER_CODE,
                saved_frame: core::ptr::null_mut(),
                dynamic_child: false,
                cwd: [0; fat16::MAX_PATH_BYTES],
                cwd_len: 0,
                #[cfg(northstar_fat16_boot)]
                http_get_network_capability: false,
                fault_record: None,
                owned_frames: b_frames,
                mmap_state: MmapState::empty(),
                mmap_page_table_frame: 0,
                #[cfg(northstar_fat16_boot)]
                file_table: FileTable::EMPTY,
                #[cfg(any(
                    northstar_process_lifecycle_test,
                    northstar_user_fault_test,
                    northstar_demand_paging_test,
                    northstar_brk_test
                ))]
                free_count_before_allocation: b_free_before,
                #[cfg(northstar_fat16_boot)]
                http_serve_network_capability: false,
            },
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
    if slot >= MAX_RUNTIME_TASKS || runtime_task(slot).task_id != ROOT_TASK_ID {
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
    if !user_stack_guard_layout_valid(pt)
        || user_page_table_entry(pt, USER_PRIVATE_PAGE) & 0x7 != 0x7
    {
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
        heap_reclaimed: [false; MAX_DEMAND_PAGES],
        kernel_stack_top: stack_top,
        user_entry: loaded.entry,
        saved_frame: core::ptr::null_mut(),
        dynamic_child: true,
        cwd: [0; fat16::MAX_PATH_BYTES],
        cwd_len: 0,
        #[cfg(northstar_fat16_boot)]
        http_get_network_capability: false,
        #[cfg(northstar_fat16_boot)]
        http_serve_network_capability: false,
        fault_record: None,
        owned_frames,
        mmap_state: MmapState::empty(),
        mmap_page_table_frame: 0,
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
        let runtime = runtime_task(slot);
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
        #[cfg(northstar_brk_test)]
        let mmap_cleanup_ready = if retired_id.get() == 4 {
            let remaining_page = runtime
                .mmap_state
                .physical_for_page(USER_MMAP_BASE + 4 * PAGE_SIZE as u64)
                .unwrap_or(0);
            runtime.mmap_state.active_region_count() == 1
                && runtime
                    .mmap_state
                    .exact_region(USER_MMAP_BASE + 4 * PAGE_SIZE as u64, PAGE_SIZE as u64)
                && runtime
                    .mmap_state
                    .mapped_page_count(USER_MMAP_BASE + 4 * PAGE_SIZE as u64, PAGE_SIZE as u64)
                    == Ok(1)
                && remaining_page != 0
                && runtime.mmap_page_table_frame != 0
                && runtime.owned_frames.addresses[..runtime.owned_frames.count]
                    .contains(&remaining_page)
                && runtime.owned_frames.addresses[..runtime.owned_frames.count]
                    .contains(&runtime.mmap_page_table_frame)
                && unsafe { addr_of!(OBSERVED_MMAP_CHILD_UNMAP_CHECK).read() }
        } else {
            true
        };
        #[cfg(northstar_brk_test)]
        if !mmap_cleanup_ready {
            serial_write(b"NORTHSTAR_KERNEL_FAIL mmap_child_exit_cleanup_state\r\n");
            exit_qemu(0x11);
        }
        poison_child_frames_for_test(&runtime.owned_frames);
        if !clear_process_child_resources(&runtime) {
            serial_write(b"NORTHSTAR_KERNEL_FAIL child_frame_release task=");
            serial_write_u32(retired_id.get());
            serial_write(b"\r\n");
            exit_qemu(0x11);
        }
        #[cfg(northstar_brk_test)]
        unsafe {
            addr_of_mut!(OBSERVED_MMAP_FRAME_COUNTS)
                .cast::<u8>()
                .add(slot)
                .write(0);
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
            #[cfg(northstar_brk_test)]
            let other_mmap_frames: usize = unsafe {
                addr_of!(OBSERVED_MMAP_FRAME_COUNTS)
                    .read()
                    .iter()
                    .enumerate()
                    .filter(|(other_slot, _)| *other_slot != slot)
                    .map(|(_, count)| *count as usize)
                    .sum()
            };
            #[cfg(not(northstar_brk_test))]
            let other_mmap_frames = 0usize;
            free_after_reclaim
                == runtime
                    .free_count_before_allocation
                    .saturating_sub(other_demand_pages + other_mmap_frames)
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
        #[cfg(northstar_brk_test)]
        if retired_id.get() == 4 {
            unsafe { addr_of_mut!(OBSERVED_MMAP_CHILD_EXIT_CLEANUP_CHECK).write(true) };
            serial_write(b"NORTHSTAR_MMAP_CHILD_EXIT_CLEANUP_OK task=4 regions=1 pages=1 page_table_released=1 frames_zero=1 released_frames=");
            serial_write_u32(runtime.owned_frames.count as u32);
            serial_write(b"\r\n");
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
            if retired_id.get() == 7 {
                if fault.vector != IDT_PAGE_FAULT_VECTOR
                    || fault.error_code != 0x6
                    || fault.fault_address != USER_STACK_GUARD_PAGE
                    || !unsafe { addr_of!(OBSERVED_STACK_GUARD_LAYOUT_VALIDATED).read() }
                {
                    serial_write(b"NORTHSTAR_KERNEL_FAIL stack_guard_fault_record_mismatch\r\n");
                    exit_qemu(0x11);
                }
                unsafe { addr_of_mut!(OBSERVED_STACK_GUARD_FAULT_REAPED).write(true) };
                serial_write(b"NORTHSTAR_STACK_GUARD_FAULT_VERIFIED task=7 vector=14 error=0x0000000000000006 cr2=");
                serial_write_hex(fault.fault_address);
                serial_write(b" layout=present_absent_present resources_reaped=1\r\n");
            }
            if matches!(retired_id.get(), 8 | 9 | 10) {
                let expected_vector = match retired_id.get() {
                    8 => IDT_DIVIDE_ERROR_VECTOR,
                    9 => IDT_BREAKPOINT_VECTOR,
                    10 => IDT_ALIGNMENT_CHECK_VECTOR,
                    _ => unreachable!(),
                };
                if fault.vector != expected_vector
                    || fault.error_code != 0
                    || fault.fault_address != 0
                    || fault.instruction_pointer == 0
                {
                    serial_write(b"NORTHSTAR_KERNEL_FAIL sync_exception_fault_record_lost task=");
                    serial_write_u32(retired_id.get());
                    serial_write(b"\r\n");
                    exit_qemu(0x11);
                }
                serial_write(b"NORTHSTAR_USER_FAULT_RIP_REAPED task=");
                serial_write_u32(retired_id.get());
                serial_write(b" vector=");
                serial_write_u32(fault.vector as u32);
                serial_write(b" raw_rip=");
                serial_write_hex(fault.instruction_pointer);
                serial_write(b" saved_frame_preserved=1\r\n");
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
            serial_write(b" mailbox=empty resources=cleared rip=");
            serial_write_hex(fault.instruction_pointer);
            serial_write(b"\r\n");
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
            if replacement.get() != 5 || runtime_task(slot).task_id != replacement {
                serial_write(b"NORTHSTAR_KERNEL_FAIL child_slot_reuse_identity\r\n");
                exit_qemu(0x11);
            }
            unsafe { addr_of_mut!(OBSERVED_CHILD_SLOT_REUSED).write(true) };
            serial_write(b"NORTHSTAR_CHILD_SLOT_REUSE_OK old=4 new=5 slot=");
            serial_write_u32(slot as u32);
            serial_write(b" identity=monotonic\r\n");
        }
        #[cfg(northstar_user_fault_test)]
        if matches!(retired_id.get(), 4 | 5 | 6 | 7 | 8 | 9) {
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
                || runtime_task(slot).task_id != replacement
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
        let double_fault_stack_top = addr_of_mut!(DOUBLE_FAULT_STACK.0)
            .cast::<u8>()
            .add(PAGE_SIZE) as u64;
        let nmi_stack_top = addr_of_mut!(NMI_STACK.0).cast::<u8>().add(PAGE_SIZE) as u64;
        let machine_check_stack_top = addr_of_mut!(MACHINE_CHECK_STACK.0)
            .cast::<u8>()
            .add(PAGE_SIZE) as u64;
        tss_bytes
            .add(36)
            .cast::<u64>()
            .write_unaligned(double_fault_stack_top);
        tss_bytes
            .add(44)
            .cast::<u64>()
            .write_unaligned(nmi_stack_top);
        tss_bytes
            .add(52)
            .cast::<u64>()
            .write_unaligned(machine_check_stack_top);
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
    }
    install_idt();
}

fn install_idt() {
    unsafe {
        let idt_ptr = addr_of_mut!(IDT).cast::<IdtEntry>();
        let stubs = addr_of!(isr_stub_table).cast::<u64>();
        for vector in 0..256usize {
            let handler = if vector as u64 == IDT_APIC_SPURIOUS_VECTOR {
                isr_spurious as *const () as usize as u64
            } else {
                stubs.add(vector).read() as u64
            };
            let attributes =
                if vector as u64 == IDT_SYSCALL_VECTOR || vector as u64 == IDT_BREAKPOINT_VECTOR {
                    0xee
                } else {
                    0x8e
                };
            idt_ptr.add(vector).write(IdtEntry {
                offset_low: handler as u16,
                selector: KERNEL_CODE_SELECTOR,
                ist: match vector as u64 {
                    IDT_NMI_VECTOR => 2,
                    IDT_DOUBLE_FAULT_VECTOR => 1,
                    IDT_MACHINE_CHECK_VECTOR => 3,
                    _ => 0,
                },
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

#[cfg(northstar_e1000_test)]
fn install_e1000_test_idt(irq_line: u8) {
    if !(3..=15).contains(&irq_line) {
        serial_write(b"NORTHSTAR_E1000_TEST_FAIL reason=invalid_irq_route\r\n");
        exit_qemu(0x11);
    }
    let vector = 32usize + irq_line as usize;
    unsafe {
        let idt_ptr = addr_of_mut!(E1000_TEST_IDT).cast::<IdtEntry>();
        let base_idt_ptr = addr_of!(IDT).cast::<IdtEntry>();
        idt_ptr
            .add(IDT_DOUBLE_FAULT_VECTOR as usize)
            .write(base_idt_ptr.add(IDT_DOUBLE_FAULT_VECTOR as usize).read());
        idt_ptr
            .add(IDT_NMI_VECTOR as usize)
            .write(base_idt_ptr.add(IDT_NMI_VECTOR as usize).read());
        let handler = isr_e1000_test as *const () as usize as u64;
        idt_ptr.add(vector).write(IdtEntry {
            offset_low: handler as u16,
            selector: KERNEL_CODE_SELECTOR,
            ist: 0,
            attributes: 0x8e,
            offset_middle: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            reserved: 0,
        });
        let idtr = IdtRegister {
            limit: (size_of::<IdtEntry>() * 48 - 1) as u16,
            base: idt_ptr as u64,
        };
        asm!("lidt [{}]", in(reg) &idtr, options(readonly, nostack, preserves_flags));
    }
}

unsafe fn make_initial_frame(index: usize, user_rip: u64) -> *mut TrapFrame {
    unsafe {
        let runtime = runtime_task(index);
        #[cfg(northstar_user_fault_test)]
        let initial_rflags = if runtime.dynamic_child && runtime.task_id.get() == 10 {
            let original_cr0: u64;
            asm!(
                "mov {}, cr0",
                out(reg) original_cr0,
                options(nomem, nostack, preserves_flags)
            );
            let requested_cr0 = original_cr0 | CR0_ALIGNMENT_MASK;
            asm!(
                "mov cr0, {}",
                in(reg) requested_cr0,
                options(nomem, nostack, preserves_flags)
            );
            let enabled_cr0: u64;
            asm!(
                "mov {}, cr0",
                out(reg) enabled_cr0,
                options(nomem, nostack, preserves_flags)
            );
            if enabled_cr0 & CR0_ALIGNMENT_MASK == 0 {
                serial_write(b"NORTHSTAR_KERNEL_FAIL alignment_check_cr0_am_readback\r\n");
                exit_qemu(0x11);
            }
            serial_write(b"NORTHSTAR_ALIGNMENT_CHECK_TEST_READY task=10 vector=17 cr0_am=1 initial_rflags_ac=1 probe=misaligned_qword\r\n");
            0x202 | RFLAGS_ALIGNMENT_MASK
        } else {
            0x202
        };
        #[cfg(not(northstar_user_fault_test))]
        let initial_rflags = 0x202;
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
            rflags: initial_rflags, // reserved bit + IF; only the #AC probe has AC set
            rsp: USER_STACK_TOP - 8,
            ss: USER_DATA_SELECTOR,
        });
        frame
    }
}

fn emit_marker(task_index: usize, marker: u64) -> i64 {
    match (task_index, marker) {
        #[cfg(northstar_anon_reclaim_test)]
        (0, 50) => {
            unsafe {
                addr_of_mut!(OBSERVED_ANON_HEAP_DIRTY_PRESERVED).write(true);
                addr_of_mut!(OBSERVED_ANON_MMAP_FREE_BEFORE)
                    .write(frame_allocator_mut().free_count());
                addr_of_mut!(OBSERVED_ANON_HEAP_RECLAIMS_BEFORE_MMAP)
                    .write(addr_of!(OBSERVED_ANON_HEAP_RECLAIMS).read());
            }
            0
        }
        #[cfg(northstar_anon_reclaim_test)]
        (0, 51) => {
            let runtime = runtime_task(0);
            let mmap_empty = runtime.mmap_state.is_empty() && runtime.mmap_page_table_frame == 0;
            unsafe {
                addr_of_mut!(OBSERVED_ANON_MMAP_DIRTY_PRESERVED).write(true);
                addr_of_mut!(OBSERVED_ANON_MMAP_FREE_AFTER)
                    .write(frame_allocator_mut().free_count());
                addr_of_mut!(OBSERVED_ANON_RECLAIM_FINAL_CHECK).write(mmap_empty);
            }
            if mmap_empty {
                0
            } else {
                -1
            }
        }
        #[cfg(northstar_anon_reclaim_test)]
        (0, 52) => {
            unsafe { addr_of_mut!(OBSERVED_ANON_RECLAIM_FINAL_CHECK).write(true) };
            0
        }
        #[cfg(northstar_anon_reclaim_test)]
        (1, 60) => {
            unsafe { addr_of_mut!(OBSERVED_ANON_CR3_ISOLATION).write(true) };
            0
        }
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
            serial_write(b"NORTHSTAR_FS_USER_READ_OK task=2 file=PERSIST.TXT bytes=40 eof=1 opaque_handle=1 stale_generation_rejected=1 bounds=1 errors=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 56) => {
            unsafe { addr_of_mut!(OBSERVED_FS_USER_READDIR).write(true) };
            serial_write(b"NORTHSTAR_FS_USER_READDIR_OK task=2 abi=44+79 nested=WEB/ASSETS entries=short83+attributes+size BIGDIR=40 pages=32+8+eof cursor=visible_ordinal traversal_rejected=1 lfn_buffer_bounds=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 53) => {
            unsafe { addr_of_mut!(OBSERVED_FS_USER_WRITE).write(true) };
            serial_write(b"NORTHSTAR_FS_USER_WRITE_OK task=2 create=exclusive append=1 nested=WEB/ASSETS readonly_denied=1 user_copy_before_io=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 57) => {
            unsafe { addr_of_mut!(OBSERVED_FS_USER_WRITE_CAPACITY).write(true) };
            serial_write(b"NORTHSTAR_FS_USER_WRITE_CAPACITY_OK task=2 max_file=61440 max_write=4096 efbig=-27 readback=exact\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 58) => {
            unsafe { addr_of_mut!(OBSERVED_FS_USER_NO_SPACE).write(true) };
            serial_write(b"NORTHSTAR_FS_USER_WRITE_NOSPACE_OK task=2 nested=WEB/ASSETS enospc=-28 empty_readback=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 80) => {
            serial_write(b"NORTHSTAR_FS_UNICODE_VFAT_OK task=2 paths=utf8_to_utf16=1 surrogate_pairs=1 max_utf16_units=255 readdir79=layout_preserved_alias_fallback=1 readdir80=788-byte_utf8_records paging_cursor=1 malformed_utf8=-22 bounds=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 54) => {
            unsafe { addr_of_mut!(OBSERVED_FS_COLD_BOOT_READBACK).write(true) };
            serial_write(b"NORTHSTAR_FS_COLD_BOOT_READBACK_OK task=2 file=NEW.TXT nested=WEB/ASSETS/NESTED.TXT exact=1 unlink=DELETE.TXT:absent REUSE.TXT:persistent\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 59) => {
            unsafe { addr_of_mut!(OBSERVED_FS_MKDIR).write(true) };
            serial_write(b"NORTHSTAR_FS_USER_MKDIR_OK task=2 syscall=45,52 nested=WEB/ASSETS/CREATED/SUB list=1 nested_file=readback mkdir_p=idempotent_existing_prefix=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 60) => {
            unsafe { addr_of_mut!(OBSERVED_FS_MKDIR_COLD_BOOT).write(true) };
            serial_write(b"NORTHSTAR_FS_COLD_BOOT_MKDIR_OK task=2 nested=WEB/ASSETS/CREATED/SUB persisted=1 file=NOTE.TXT exact=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 61) => {
            unsafe { addr_of_mut!(OBSERVED_FS_MKDIR_NOSPACE).write(true) };
            serial_write(b"NORTHSTAR_FS_USER_MKDIR_NOSPACE_OK task=2 syscalls=45,52 parent=WEB/ASSETS enospc=-28 parent_listing=unchanged\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 62) => {
            unsafe { addr_of_mut!(OBSERVED_FS_USER_UNLINK).write(true) };
            serial_write(b"NORTHSTAR_FS_USER_UNLINK_OK task=2 file=DELETE.TXT root_only=1 busy=-16 invalid=-22 missing=-2 directory=-21 deleted=1 enumeration_absent=1 cluster_reuse=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 63) => {
            unsafe { addr_of_mut!(OBSERVED_FS_USER_UNLINK_NOSPACE).write(true) };
            serial_write(
                b"NORTHSTAR_FS_USER_UNLINK_NOSPACE_OK task=2 freed_cluster=1 recreate_write=1\r\n",
            );
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 64) => {
            unsafe { addr_of_mut!(OBSERVED_FS_RMDIR).write(true) };
            serial_write(b"NORTHSTAR_FS_USER_RMDIR_OK task=2 root_only=1 empty=1 nested=1 nonempty=-39 file=-20 invalid=-22 missing=-2 enumeration_absent=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 65) => {
            unsafe { addr_of_mut!(OBSERVED_FS_RMDIR_COLD_BOOT).write(true) };
            serial_write(b"NORTHSTAR_FS_COLD_BOOT_RMDIR_OK task=2 persisted=RECOVER deleted=1 freed_cluster_reused_by=AFTERDIR.TXT readback=exact\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 66) => {
            unsafe { addr_of_mut!(OBSERVED_FS_RENAME).write(true) };
            serial_write(b"NORTHSTAR_FS_USER_RENAME_OK task=2 syscall=48 same_directory=1 cross_directory_move=1 no_replace=1 busy=-16 invalid=-22 missing=-2 directory_cycle=-40 source_hidden=1 data_preserved=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 67) => {
            unsafe { addr_of_mut!(OBSERVED_FS_RENAME_COLD_BOOT).write(true) };
            serial_write(b"NORTHSTAR_FS_COLD_BOOT_RENAME_OK task=2 persisted=WEB/ASSETS/MOVED.TXT cross_directory_move=1 restored=PERSIST.TXT content=exact\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 68) => {
            unsafe { addr_of_mut!(OBSERVED_FS_APPEND_OPEN).write(true) };
            serial_write(b"NORTHSTAR_FS_APPEND_OPEN_OK task=2 file=WEB/ASSETS/NOTE.TXT append_at_eof=1 persists=1 readonly=-13 missing=-2 directory=-21 max_size_efbig=-27\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 69) => {
            unsafe { addr_of_mut!(OBSERVED_FS_TRUNCATE).write(true) };
            serial_write(b"NORTHSTAR_FS_TRUNCATE_OK task=2 syscall=50 root_only=1 multi_cluster=1 entry_preserved=1 empty_readback=1 busy=-16 readonly=-13 missing=-2 directory=-21 invalid=-22 cluster_reuse=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 70) => {
            unsafe { addr_of_mut!(OBSERVED_FS_TRUNCATE_COLD_BOOT).write(true) };
            serial_write(b"NORTHSTAR_FS_COLD_BOOT_TRUNCATE_OK task=2 file=TRUNC.TXT size=0 entry_preserved=1 empty_readback=1 reuse=TREREUSE.TXT content=exact\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 71) => {
            unsafe { addr_of_mut!(OBSERVED_FS_CHMOD).write(true) };
            serial_write(b"NORTHSTAR_FS_CHMOD_OK task=2 syscall=51 root_only=1 readonly_toggle=1 append_denied=-13 busy=-16 invalid=-22 data_preserved=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 72) => {
            unsafe { addr_of_mut!(OBSERVED_FS_CHMOD_COLD_BOOT).write(true) };
            serial_write(b"NORTHSTAR_FS_COLD_BOOT_CHMOD_OK task=2 file=CHMOD.TXT readonly_persisted=1 writable_restore=1 busy=-16 data_preserved=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 73) => {
            unsafe { addr_of_mut!(OBSERVED_FS_REMOVE_TREE).write(true) };
            serial_write(b"NORTHSTAR_FS_REMOVE_TREE_OK task=2 syscall=53 nested=1 deleted=1 sibling_preserved=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 74) => {
            unsafe { addr_of_mut!(OBSERVED_FS_SEEK).write(true) };
            serial_write(b"NORTHSTAR_FS_SEEK_OK task=2 syscall=55 absolute=1 eof=1 invalid_offset_unchanged=1 writable_denied=1 descriptor_checked=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 75) => {
            unsafe { addr_of_mut!(OBSERVED_FS_PREAD).write(true) };
            serial_write(b"NORTHSTAR_FS_PREAD_OK task=2 syscall=57 offset_read=1 cursor_preserved=1 short_eof=1 eof=1 past_eof=1 max_u64=1 bounds=1 errors=1 writable_denied=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 77) => {
            unsafe { addr_of_mut!(OBSERVED_FS_PWRITE).write(true) };
            serial_write(b"NORTHSTAR_FS_PWRITE_OK task=2 syscall=58 overwrite=1 extend_at_eof=1 no_holes=1 cursor_preserved=1 append_after_extension=1 cold_boot=1 limits=1 errors=1 root_only=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (0, 76) => {
            serial_write(b"NORTHSTAR_FS_USER_STAT_OK task=2 syscall=56 root=1 file=1 nested=1 path_bounds=1 errors=1 readonly=1\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (1, 52) => {
            unsafe { addr_of_mut!(OBSERVED_FS_DESCRIPTOR_ISOLATION).write(true) };
            serial_write(b"NORTHSTAR_FS_DESCRIPTOR_ISOLATION_OK task=3 received_root_handle=1 result=EACCES\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (1, 74) => {
            let runtime = runtime_task(task_index);
            if runtime.task_id.get() != current_id()
                || os_root_filesystem_authorized(task_index, current_id())
            {
                serial_write(b"NORTHSTAR_KERNEL_FAIL fat16_df_non_root_authorized\r\n");
                exit_qemu(0x11);
            }
            serial_write(b"NORTHSTAR_FS_SPACE_NON_ROOT_DENIED task=3 syscall=54 result=EACCES\r\n");
            0
        }
        #[cfg(northstar_fat16_user_abi_test)]
        (1, 55) => {
            let runtime = runtime_task(task_index);
            if runtime.task_id.get() != current_id()
                || os_root_filesystem_authorized(task_index, current_id())
            {
                serial_write(b"NORTHSTAR_KERNEL_FAIL fat16_non_root_authorized\r\n");
                exit_qemu(0x11);
            }
            unsafe { addr_of_mut!(OBSERVED_FS_NON_ROOT_DENIED).write(true) };
            serial_write(b"NORTHSTAR_FS_NON_ROOT_DENIED task=3 operations=open_read_seek_pread_pwrite_stat_create_mkdir_mkdir_p_write_unlink_rmdir_remove_tree_copy_tree_rename_append_open_truncate_chmod_close_readdir_long_readdir_df=EACCES result=EACCES\r\n");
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
            let runtime = runtime_task(0);
            let page0 = runtime
                .mmap_state
                .physical_for_page(USER_MMAP_BASE)
                .unwrap_or(0);
            let page1 = runtime
                .mmap_state
                .physical_for_page(USER_MMAP_BASE + PAGE_SIZE as u64)
                .unwrap_or(0);
            let leaf0 = anonymous_mmap_leaf_entry(&runtime, USER_MMAP_BASE);
            let leaf1 = anonymous_mmap_leaf_entry(&runtime, USER_MMAP_BASE + PAGE_SIZE as u64);
            let root_owned = unsafe {
                kernel_mut()
                    .task_record(runtime.task_id)
                    .is_some_and(|record| record.principal_id == ROOT_PRINCIPAL_ID)
            };
            if runtime.task_id.get() != 2
                || runtime.heap_break != USER_HEAP_START + PAGE_SIZE as u64
                || runtime.heap_frames[0] == 0
                || runtime.heap_frames[1] != 0
                || !root_owned
                || !runtime
                    .mmap_state
                    .exact_region(USER_MMAP_BASE, 2 * PAGE_SIZE as u64)
                || runtime
                    .mmap_state
                    .mapped_page_count(USER_MMAP_BASE, 2 * PAGE_SIZE as u64)
                    != Ok(2)
                || page0 == 0
                || page1 == 0
                || page0 == page1
                || leaf0 & 0x7 != 0x7
                || leaf1 & 0x7 != 0x7
                || leaf0 & (1u64 << 63) == 0
                || leaf1 & (1u64 << 63) == 0
                || leaf0 & 0x000f_ffff_ffff_f000 != page0
                || leaf1 & 0x000f_ffff_ffff_f000 != page1
                || runtime.mmap_page_table_frame == 0
                || unsafe { addr_of!(OBSERVED_MMAP_FRAME_COUNTS).read()[0] } != 3
            {
                serial_write(b"NORTHSTAR_KERNEL_FAIL brk_task_a_state\r\n");
                return -1;
            }
            unsafe { addr_of_mut!(OBSERVED_BRK_TASK_A_CHECK).write(true) };
            serial_write(b"NORTHSTAR_BRK_TASK_A_OK invalid_rollback=1 shrink_release=1 regrow_zero=1 cross_page_rw=1\r\n");
            serial_write(b"NORTHSTAR_MMAP_PARENT_OK task=2 regions=1 pages=2 zero_read_write=1 invalid_rollback=1 overlap=reject oversized=reject private=1 nx=1 root_principal=1\r\n");
            0
        }
        #[cfg(northstar_brk_test)]
        (1, 43) => {
            let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
            let parent = tasks[0];
            let sibling = tasks[1];
            let parent_page0 = parent
                .mmap_state
                .physical_for_page(USER_MMAP_BASE)
                .unwrap_or(0);
            let parent_page1 = parent
                .mmap_state
                .physical_for_page(USER_MMAP_BASE + PAGE_SIZE as u64)
                .unwrap_or(0);
            let sibling_page0 = sibling
                .mmap_state
                .physical_for_page(USER_MMAP_BASE)
                .unwrap_or(0);
            let sibling_page1 = sibling
                .mmap_state
                .physical_for_page(USER_MMAP_BASE + PAGE_SIZE as u64)
                .unwrap_or(0);
            let sibling_leaf0 = anonymous_mmap_leaf_entry(&sibling, USER_MMAP_BASE);
            let sibling_leaf1 =
                anonymous_mmap_leaf_entry(&sibling, USER_MMAP_BASE + PAGE_SIZE as u64);
            let root_owned = unsafe {
                let kernel = kernel_mut();
                kernel
                    .task_record(parent.task_id)
                    .is_some_and(|record| record.principal_id == ROOT_PRINCIPAL_ID)
                    && kernel
                        .task_record(sibling.task_id)
                        .is_some_and(|record| record.principal_id == ROOT_PRINCIPAL_ID)
            };
            let valid = current_id() == 3
                && parent.task_id.get() == 2
                && sibling.task_id.get() == 3
                && parent.cr3 != sibling.cr3
                && root_owned
                && parent
                    .mmap_state
                    .exact_region(USER_MMAP_BASE, 2 * PAGE_SIZE as u64)
                && sibling
                    .mmap_state
                    .exact_region(USER_MMAP_BASE, 2 * PAGE_SIZE as u64)
                && parent_page0 != 0
                && parent_page1 != 0
                && sibling_page0 != 0
                && sibling_page1 != 0
                && parent_page0 != sibling_page0
                && parent_page1 != sibling_page1
                && parent.mmap_page_table_frame != sibling.mmap_page_table_frame
                && sibling_leaf0 & 0x7 == 0x7
                && sibling_leaf1 & 0x7 == 0x7
                && sibling_leaf0 & (1u64 << 63) != 0
                && sibling_leaf1 & (1u64 << 63) != 0
                && sibling_leaf0 & 0x000f_ffff_ffff_f000 == sibling_page0
                && sibling_leaf1 & 0x000f_ffff_ffff_f000 == sibling_page1
                && unsafe { (parent_page0 as *const u64).read() } == 0x1122_aabb_3344_ccdd
                && unsafe { (parent_page1 as *const u64).read() } == 0x5566_eeff_7788_9900
                && unsafe { (sibling_page0 as *const u64).read() } == 0xbbbb_cccc_dddd_eeee
                && unsafe { (sibling_page1 as *const u64).read() } == 0x1234_5678_90ab_cdef
                && unsafe { addr_of!(OBSERVED_MMAP_FRAME_COUNTS).read()[0] } == 3
                && unsafe { addr_of!(OBSERVED_MMAP_FRAME_COUNTS).read()[1] } == 3;
            if !valid {
                serial_write(b"NORTHSTAR_KERNEL_FAIL mmap_root_sibling_isolation\r\n");
                return -1;
            }
            unsafe { addr_of_mut!(OBSERVED_MMAP_ROOT_SIBLING_CHECK).write(true) };
            serial_write(b"NORTHSTAR_MMAP_ROOT_SIBLING_OK tasks=2,3 same_virtual_address=1 private_cr3=1 private_frames=1 nx=1 root_principal=1\r\n");
            0
        }
        #[cfg(northstar_brk_test)]
        (1, 44) => {
            let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
            let parent = tasks[0];
            let sibling = tasks[1];
            let parent_page0 = parent
                .mmap_state
                .physical_for_page(USER_MMAP_BASE)
                .unwrap_or(0);
            let valid = current_id() == 3
                && sibling.task_id.get() == 3
                && sibling.mmap_state.is_empty()
                && sibling.mmap_page_table_frame == 0
                && parent
                    .mmap_state
                    .exact_region(USER_MMAP_BASE, 2 * PAGE_SIZE as u64)
                && parent_page0 != 0
                && unsafe { (parent_page0 as *const u64).read() } == 0x1122_aabb_3344_ccdd
                && unsafe { addr_of!(OBSERVED_MMAP_FRAME_COUNTS).read()[0] } == 3
                && unsafe { addr_of!(OBSERVED_MMAP_FRAME_COUNTS).read()[1] } == 0;
            if !valid {
                serial_write(b"NORTHSTAR_KERNEL_FAIL mmap_root_sibling_unmap_isolation\r\n");
                return -1;
            }
            unsafe { addr_of_mut!(OBSERVED_MMAP_ROOT_SIBLING_UNMAP_CHECK).write(true) };
            serial_write(b"NORTHSTAR_MMAP_ROOT_SIBLING_UNMAP_OK task=3 regions=0 pages=0 page_table_released=1 task2_survived=1\r\n");
            0
        }
        (0, 6) => {
            if cfg!(any(
                northstar_timer_preemption_test,
                northstar_timer_preemption_profile
            )) {
                unsafe { addr_of_mut!(OBSERVED_TIMER_A_DONE).write(true) };
                unsafe { addr_of_mut!(OBSERVED_FPU_A_OK).write(true) };
                serial_write(b"NORTHSTAR_TIMER_TASK_DONE task=2\r\n");
                serial_write(b"NORTHSTAR_FPU_CONTEXT_OK task=2\r\n");
            } else {
                serial_write(b"NORTHSTAR_STATIC_PIE_RELATIVE_RELOCATION_OK task=2 cpl=3\r\n");
            }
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
            let child_page0 = child
                .mmap_state
                .physical_for_page(USER_MMAP_BASE)
                .unwrap_or(0);
            let child_page1 = child
                .mmap_state
                .physical_for_page(USER_MMAP_BASE + PAGE_SIZE as u64)
                .unwrap_or(0);
            let parent_page0 = parent
                .mmap_state
                .physical_for_page(USER_MMAP_BASE)
                .unwrap_or(0);
            let parent_page1 = parent
                .mmap_state
                .physical_for_page(USER_MMAP_BASE + PAGE_SIZE as u64)
                .unwrap_or(0);
            let child_leaf0 = anonymous_mmap_leaf_entry(&child, USER_MMAP_BASE);
            let child_leaf1 = anonymous_mmap_leaf_entry(&child, USER_MMAP_BASE + PAGE_SIZE as u64);
            let private = current_id() == 4
                && child.heap_break == USER_HEAP_START + PAGE_SIZE as u64 + 32
                && child.heap_frames[0] != 0
                && child.heap_frames[1] != 0
                && parent.heap_frames[0] != 0
                && parent.heap_frames[1] == 0
                && child.heap_frames[0] != parent.heap_frames[0]
                && child.cr3 != parent.cr3
                && child.mmap_state.active_region_count() == 2
                && child
                    .mmap_state
                    .exact_region(USER_MMAP_BASE, 2 * PAGE_SIZE as u64)
                && child
                    .mmap_state
                    .exact_region(USER_MMAP_BASE + 4 * PAGE_SIZE as u64, PAGE_SIZE as u64)
                && child
                    .mmap_state
                    .mapped_page_count(USER_MMAP_BASE, 2 * PAGE_SIZE as u64)
                    == Ok(2)
                && child
                    .mmap_state
                    .mapped_page_count(USER_MMAP_BASE + 4 * PAGE_SIZE as u64, PAGE_SIZE as u64)
                    == Ok(1)
                && child_page0 != 0
                && child_page1 != 0
                && child_page0 != parent_page0
                && child_page1 != parent_page1
                && child.mmap_page_table_frame != 0
                && child.mmap_page_table_frame != parent.mmap_page_table_frame
                && child_leaf0 & 0x7 == 0x7
                && child_leaf1 & 0x7 == 0x7
                && child_leaf0 & (1u64 << 63) != 0
                && child_leaf1 & (1u64 << 63) != 0
                && child_leaf0 & 0x000f_ffff_ffff_f000 == child_page0
                && child_leaf1 & 0x000f_ffff_ffff_f000 == child_page1
                && unsafe { (child_page0 as *const u64).read() } == 0x0ddc_ba44_33bb_aa22
                && unsafe { (child_page1 as *const u64).read() } == 0x0099_8877_66ff_eedd
                && unsafe { (parent_page0 as *const u64).read() } == 0x1122_aabb_3344_ccdd
                && unsafe { (parent_page1 as *const u64).read() } == 0x5566_eeff_7788_9900
                && unsafe { addr_of!(OBSERVED_MMAP_FRAME_COUNTS).read()[2] } == 4;
            if !private {
                serial_write(b"NORTHSTAR_KERNEL_FAIL mmap_child_isolation\r\n");
                return -1;
            }
            unsafe { addr_of_mut!(OBSERVED_BRK_CHILD_CHECK).write(true) };
            serial_write(b"NORTHSTAR_BRK_CHILD_OK task=4 pages=2 zero_read_write=1 same_virtual_address=1 private_cr3=1\r\n");
            serial_write(b"NORTHSTAR_MMAP_CHILD_OK task=4 regions=2 pages=3 same_virtual_address=1 private_cr3=1 private_frames=1 nx=1\r\n");
            0
        }
        #[cfg(northstar_brk_test)]
        (2, 42) => {
            let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
            let child = tasks[2];
            let parent = tasks[0];
            let remaining_frame = child
                .mmap_state
                .physical_for_page(USER_MMAP_BASE + 4 * PAGE_SIZE as u64)
                .unwrap_or(0);
            let remaining_leaf =
                anonymous_mmap_leaf_entry(&child, USER_MMAP_BASE + 4 * PAGE_SIZE as u64);
            if current_id() != 4
                || child.mmap_state.active_region_count() != 1
                || child.mmap_state.physical_for_page(USER_MMAP_BASE).is_some()
                || remaining_frame == 0
                || remaining_leaf & 0x7 != 0x7
                || remaining_leaf & (1u64 << 63) == 0
                || remaining_leaf & 0x000f_ffff_ffff_f000 != remaining_frame
                || unsafe { (remaining_frame as *const u64).read() } != 0x7aa5_5aa5_dead_c0de
                || parent.mmap_state.active_region_count() != 1
                || unsafe { addr_of!(OBSERVED_MMAP_FRAME_COUNTS).read()[2] } != 2
            {
                serial_write(b"NORTHSTAR_KERNEL_FAIL mmap_child_exact_unmap\r\n");
                return -1;
            }
            unsafe { addr_of_mut!(OBSERVED_MMAP_CHILD_UNMAP_CHECK).write(true) };
            serial_write(b"NORTHSTAR_MMAP_CHILD_UNMAP_OK task=4 remaining_region=1 remaining_pages=1 first_region_gone=1 sibling_survived=1\r\n");
            0
        }
        #[cfg(northstar_brk_test)]
        (0, 42) => {
            let runtime = runtime_task(0);
            let child_reaped = unsafe { kernel_mut().lookup_task_id(4).is_none() };
            let counts = unsafe { addr_of!(OBSERVED_MMAP_FRAME_COUNTS).read() };
            if runtime.task_id.get() != 2
                || !runtime.mmap_state.is_empty()
                || runtime.mmap_page_table_frame != 0
                || counts[0] != 0
                || !child_reaped
                || !unsafe { addr_of!(OBSERVED_MMAP_CHILD_UNMAP_CHECK).read() }
            {
                serial_write(b"NORTHSTAR_KERNEL_FAIL mmap_parent_cleanup\r\n");
                return -1;
            }
            unsafe { addr_of_mut!(OBSERVED_MMAP_PARENT_CLEANUP_CHECK).write(true) };
            serial_write(b"NORTHSTAR_MMAP_PARENT_CLEANUP_OK task=2 regions=0 pages=0 page_table_released=1 child_fault_reaped=1\r\n");
            0
        }
        #[cfg(northstar_user_fault_test)]
        (2, 30) => {
            let task_id = current_id();
            let expected_vector = match task_id {
                4 => IDT_INVALID_OPCODE_VECTOR as u32,
                5 => IDT_PAGE_FAULT_VECTOR as u32,
                6 => IDT_GENERAL_PROTECTION_VECTOR as u32,
                7 => IDT_PAGE_FAULT_VECTOR as u32,
                8 => IDT_DIVIDE_ERROR_VECTOR as u32,
                9 => IDT_BREAKPOINT_VECTOR as u32,
                10 => IDT_ALIGNMENT_CHECK_VECTOR as u32,
                _ => u32::MAX,
            };
            let pending = {
                let kernel = unsafe { kernel_mut() };
                kernel
                    .lookup_task_id(task_id)
                    .and_then(|id| kernel.pending_message_count(id))
            };
            if expected_vector == u32::MAX || (task_id == 4 && pending != Some(1)) {
                serial_write(b"NORTHSTAR_KERNEL_FAIL fault_child_arming_state\r\n");
                return -1;
            }
            if task_id == 4 {
                unsafe { addr_of_mut!(OBSERVED_FAULT_CHILD_MAILBOX_PENDING).write(true) };
                serial_write(b"NORTHSTAR_FAULT_CHILD_MAILBOX_PENDING task=4 count=1\r\n");
            }
            if task_id == 7 {
                let runtime = runtime_task(2);
                let page_table = runtime.owned_frames.addresses[3] as *const u64;
                let guard_entry = user_page_table_entry(page_table, USER_STACK_GUARD_PAGE);
                let stack_entry = user_page_table_entry(page_table, USER_STACK_PAGE);
                let private_entry = user_page_table_entry(page_table, USER_PRIVATE_PAGE);
                if runtime.task_id.get() != 7
                    || guard_entry != 0
                    || stack_entry & 0x7 != 0x7
                    || stack_entry & (1 << 63) == 0
                    || private_entry & 0x7 != 0x7
                    || private_entry & (1 << 63) == 0
                {
                    serial_write(b"NORTHSTAR_KERNEL_FAIL stack_guard_pte_layout\r\n");
                    return -1;
                }
                unsafe { addr_of_mut!(OBSERVED_STACK_GUARD_LAYOUT_VALIDATED).write(true) };
                serial_write(b"NORTHSTAR_STACK_GUARD_LAYOUT task=7 stack=");
                serial_write_hex(USER_STACK_PAGE);
                serial_write(b" guard=");
                serial_write_hex(USER_STACK_GUARD_PAGE);
                serial_write(b" private=");
                serial_write_hex(USER_PRIVATE_PAGE);
                serial_write(b" guard_pte=0x0000000000000000 stack_present_user_rw_nx=1 private_present_user_rw_nx=1\r\n");
            }
            serial_write(b"NORTHSTAR_FAULT_CHILD_ARMED task=");
            serial_write_u32(task_id);
            serial_write(b" expected_vector=");
            serial_write_u32(expected_vector);
            serial_write(b" cpl=3\r\n");
            0
        }
        #[cfg(northstar_user_fault_test)]
        (2, 31) if matches!(current_id(), 8 | 9 | 10) => 0,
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
        #[cfg(northstar_user_fault_test)]
        (1, 41..=44) => {
            let task_id = current_id();
            let (required_reaps, required_fault_mask, progress_bit, stage) = match marker {
                41 => (4, 7, 64, b"after_guard" as &[u8]),
                42 => (5, 15, 128, b"after_de" as &[u8]),
                43 => (6, 31, 256, b"after_bp" as &[u8]),
                44 => (7, 63, 512, b"after_ac" as &[u8]),
                _ => unreachable!(),
            };
            let reaps = unsafe { addr_of!(OBSERVED_USER_FAULT_REAPS).read() };
            let fault_mask = unsafe { addr_of!(OBSERVED_USER_FAULT_VECTOR_MASK).read() };
            let guard_reaped = unsafe { addr_of!(OBSERVED_STACK_GUARD_FAULT_REAPED).read() };
            if task_id != 3 {
                -1
            } else if reaps < required_reaps || (marker == 41 && !guard_reaped) {
                0
            } else if fault_mask != required_fault_mask {
                -1
            } else if record_fault_sibling_progress(3, required_fault_mask, progress_bit, stage)
                == 0
            {
                1
            } else {
                -1
            }
        }
        #[cfg(northstar_user_fault_test)]
        (0, 40) => {
            let ready = unsafe {
                addr_of!(OBSERVED_USER_FAULT_REAPS).read() == 7
                    && addr_of!(OBSERVED_FAULT_CHILD_SPAWNS).read() == 7
                    && addr_of!(OBSERVED_FAULT_RESOURCES_CLEARED).read() == 7
                    && addr_of!(OBSERVED_USER_FAULT_VECTOR_MASK).read() == 63
                    && addr_of!(OBSERVED_FAULT_SIBLING_MASK).read() & 0x3df == 0x3df
                    && addr_of!(OBSERVED_STACK_GUARD_LAYOUT_VALIDATED).read()
                    && addr_of!(OBSERVED_STACK_GUARD_FAULT_REAPED).read()
            };
            if !ready {
                serial_write(b"NORTHSTAR_STACK_GUARD_WAIT task=2 reaps=");
                serial_write_u32(unsafe { addr_of!(OBSERVED_USER_FAULT_REAPS).read() });
                serial_write(b" spawns=");
                serial_write_u32(unsafe { addr_of!(OBSERVED_FAULT_CHILD_SPAWNS).read() });
                serial_write(b" resources=");
                serial_write_u32(unsafe { addr_of!(OBSERVED_FAULT_RESOURCES_CLEARED).read() });
                serial_write(b" sibling_mask=");
                serial_write_u32(unsafe { addr_of!(OBSERVED_FAULT_SIBLING_MASK).read() as u32 });
                serial_write(b" layout=");
                serial_write_u32(unsafe {
                    addr_of!(OBSERVED_STACK_GUARD_LAYOUT_VALIDATED).read() as u32
                });
                serial_write(b" guard_reaped=");
                serial_write_u32(unsafe {
                    addr_of!(OBSERVED_STACK_GUARD_FAULT_REAPED).read() as u32
                });
                serial_write(b"\r\n");
                0
            } else if record_fault_sibling_progress(2, 63, 32, b"after_sync_exceptions") == 0 {
                1
            } else {
                -1
            }
        }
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
        _ => {
            serial_write(b"NORTHSTAR_SYSCALL_REJECTED invalid_report\r\n");
            ABI_UNSUPPORTED
        }
    }
}

fn start_ready_task(kernel: &mut Kernel, index: usize) -> Option<*mut TrapFrame> {
    let runtime = runtime_task(index);
    let task_id = runtime.task_id;
    if unsafe { kernel.scheduler_start_task(task_id.get()) }.is_err() {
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

#[unsafe(no_mangle)]
extern "C" fn kernel_idle_network_service_once() {
    #[cfg(northstar_fat16_boot)]
    {
        // The assembly idle loop enters with interrupts disabled; this bounded
        // pump may touch e1000/DHCP state but never runs inside an IRQ handler.
        os_network::service_once();
        e1000::note_idle_hlt();
        unsafe {
            if !addr_of!(OBSERVED_IDLE_NETWORK_PUMP).read() {
                addr_of_mut!(OBSERVED_IDLE_NETWORK_PUMP).write(true);
                serial_write(
                    b"NORTHSTAR_IDLE_NETWORK_PUMP cpl=0 irq=event_top_half bounded_rx=1 idle=sti_hlt\r\n",
                );
            }
        }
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
    for offset in 1..MAX_RUNTIME_TASKS {
        let candidate = (previous + offset) % MAX_RUNTIME_TASKS;
        let runtime = runtime_task(candidate);
        if runtime.task_id == ROOT_TASK_ID || runtime.cr3 == 0 {
            continue;
        }
        let state = kernel
            .task_record(runtime.task_id)
            .map(|record| record.state);
        if state == Some(TaskState::Ready) {
            return start_ready_task(kernel, candidate).unwrap_or(core::ptr::null_mut());
        }
    }
    let current = runtime_task(previous);
    if current.task_id != ROOT_TASK_ID
        && current.cr3 != 0
        && kernel
            .task_record(current.task_id)
            .is_some_and(|record| record.state == TaskState::Ready)
    {
        return start_ready_task(kernel, previous).unwrap_or(core::ptr::null_mut());
    }
    if kernel.has_blocked_user_tasks() {
        #[cfg(northstar_udp_user_api_test)]
        {
            let root_task_id = runtime_task(0).task_id;
            if kernel.task_record(root_task_id).is_some_and(|task| {
                task.principal_id == ROOT_PRINCIPAL_ID && task.state == TaskState::Exited
            }) {
                return core::ptr::null_mut();
            }
        }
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
            unsafe {
                (&mut *addr_of_mut!(KEYBOARD_QUEUE)).push(byte);
                addr_of_mut!(KEYBOARD_INPUT_SOURCE).write(KEYBOARD_SOURCE_PS2);
            }
        }
    }
    complete_external_irq(1);
}

fn irq_is_ioapic_routed(irq: u8) -> bool {
    #[cfg(not(northstar_e1000_test))]
    if irq < 16 {
        return unsafe { addr_of!(IOAPIC_ROUTED_IRQS).read() & (1u16 << irq) != 0 };
    }
    let _ = irq;
    false
}

fn complete_external_irq(irq: u8) {
    if irq_is_ioapic_routed(irq) {
        #[cfg(not(northstar_e1000_test))]
        if unsafe { addr_of!(LAPIC_APIC_ACTIVE).read() } {
            lapic_write(LAPIC_EOI_OFFSET, 0);
        }
        return;
    }
    if irq >= 8 {
        port_out(0xa0, 0x20);
    }
    port_out(0x20, 0x20);
}

fn handle_pic_irq_interrupt(frame_ptr: *mut TrapFrame, vector: u64) -> *mut TrapFrame {
    let irq = (vector - IDT_TIMER_VECTOR) as u8;
    if irq == 14 {
        ata_pio::handle_interrupt();
    }
    #[cfg(not(northstar_kernel_cpu_test))]
    let is_e1000_line = e1000::interrupt_line() == Some(irq);
    #[cfg(not(northstar_kernel_cpu_test))]
    if is_e1000_line {
        // Reading ICR first deasserts level-triggered PCI INTx before PIC EOI.
        let _ = e1000::handle_interrupt();
    }
    complete_external_irq(irq);
    #[cfg(not(northstar_kernel_cpu_test))]
    if is_e1000_line {
        e1000::note_pic_eoi();
    }
    frame_ptr
}

fn handle_timer_interrupt(frame_ptr: *mut TrapFrame) -> *mut TrapFrame {
    // Vector 32 is shared by the APIC timer and legacy PIC IRQ0 fallback. EOI
    // the controller that actually owns the active timer route before switching.
    #[cfg(not(northstar_e1000_test))]
    if unsafe { addr_of!(LAPIC_TIMER_ACTIVE).read() } {
        lapic_write(LAPIC_EOI_OFFSET, 0);
    } else {
        port_out(0x20, 0x20);
    }
    #[cfg(northstar_e1000_test)]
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
    let woken = unsafe { kernel_mut().timer_tick() };
    if unsafe { addr_of!(IDLE_CONTEXT_ACTIVE).read() } {
        if !unsafe { addr_of!(OBSERVED_IDLE_TICK).read() } {
            unsafe { addr_of_mut!(OBSERVED_IDLE_TICK).write(true) };
            serial_write(b"NORTHSTAR_IDLE_TIMER_TICK tick=");
            serial_write_u32(ticks);
            serial_write(b" woken=");
            serial_write_u32(woken as u32);
            serial_write(b"\r\n");
        }
        let previous = current_index();
        let ready_index = {
            let kernel = unsafe { kernel_mut() };
            (1..=2)
                .map(|offset| (previous + offset) % 2)
                .find(|&candidate| {
                    let runtime = runtime_task(candidate);
                    kernel
                        .task_record(runtime.task_id)
                        .is_some_and(|task| task.state == TaskState::Ready)
                })
        };
        if let Some(index) = ready_index {
            let runtime = runtime_task(index);
            if woken != 0 {
                unsafe { addr_of_mut!(OBSERVED_IDLE_WAKE).write(true) };
                serial_write(b"NORTHSTAR_IDLE_WAKE_EVENT source=timer task=");
                serial_write_u32(runtime.task_id.get());
                serial_write(b" tick=");
                serial_write_u32(ticks);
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
    // Kernel-mode timer IRQs can arrive while an interruptible device wait is
    // in progress. They update deadlines but must never preempt a kernel frame.
    if unsafe { (*frame_ptr).cs } & 3 == 0 {
        return frame_ptr;
    }

    // In DHCP-enabled OS_ROOT builds the timer is needed for idle wakeups, not to
    // change the existing cooperative scheduling policy for running tasks.
    let preemption_profile_enabled = cfg!(any(
        northstar_timer_preemption_test,
        northstar_timer_preemption_profile
    ));
    if !preemption_profile_enabled {
        return frame_ptr;
    }

    let current = current_index();
    let next = (current + 1) % 2;
    let current_runtime = runtime_task(current);
    let next_runtime = runtime_task(next);
    let (current_running, peer_ready) = {
        let kernel = unsafe { kernel_mut() };
        let current_running = kernel
            .task_record(current_runtime.task_id)
            .is_some_and(|task| task.state == TaskState::Running);
        let peer_ready = kernel
            .task_record(next_runtime.task_id)
            .is_some_and(|task| task.state == TaskState::Ready);
        (current_running, peer_ready)
    };
    if !timer_preemption::should_preempt(
        preemption_profile_enabled,
        unsafe { (*frame_ptr).cs },
        current_running,
        peer_ready,
    ) {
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
        kernel_mut().timer_preempt(current_runtime.task_id.get(), next_runtime.task_id.get())
    };
    if transition.is_err() {
        serial_write(b"NORTHSTAR_KERNEL_FAIL timer_preempt_transition\r\n");
        exit_qemu(0x11);
    }

    let selected = runtime_task(next);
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
    if preemptions <= 4 {
        serial_write(b"NORTHSTAR_TIMER_PREEMPT from=");
        serial_write_u32(current_runtime.task_id.get());
        serial_write(b" to=");
        serial_write_u32(selected.task_id.get());
        serial_write(b" tick=");
        serial_write_u32(ticks);
        serial_write(b"\r\n");
    }
    selected.saved_frame
}

fn mapping_error_errno(error: MappingError) -> i64 {
    match error {
        MappingError::NoMemory => ABI_NO_MEMORY,
        MappingError::MisalignedAddress
        | MappingError::InvalidLength
        | MappingError::AddressOverflow
        | MappingError::OutOfRange
        | MappingError::Overlap
        | MappingError::NotExactRegion => ABI_INVALID_ARGUMENT,
    }
}

fn handle_mmap(index: usize, task_id: u32, start: u64, length: u64) -> i64 {
    let mut runtime = runtime_task(index);
    if runtime.task_id.get() != task_id || runtime.cr3 == 0 {
        return ABI_INVALID_ARGUMENT;
    }
    if !unsafe { addr_of!(NX_ENABLED).read() } {
        return ABI_UNSUPPORTED;
    }
    let result = runtime.mmap_state.reserve(start, length);
    if result.is_ok() {
        unsafe {
            addr_of_mut!(RUNTIME_TASKS)
                .cast::<RuntimeTask>()
                .add(index)
                .write(runtime);
        }
    }
    serial_write(b"NORTHSTAR_MMAP_CALL task=");
    serial_write_u32(task_id);
    serial_write(b" addr=");
    serial_write_hex(start);
    serial_write(b" length=");
    serial_write_hex(length);
    serial_write(b" status=");
    match result {
        Ok(()) => {
            serial_write(b"ok reserved=1 lazy=1 private=1 nx=1\r\n");
            start as i64
        }
        Err(error) => {
            serial_write(if error == MappingError::NoMemory {
                b"no_memory errno=-12\r\n"
            } else {
                b"invalid errno=-22\r\n"
            });
            mapping_error_errno(error)
        }
    }
}

#[cfg(any(northstar_fat16_boot, northstar_mmap_protection_test))]
fn handle_mmap_protect_read_only(index: usize, task_id: u32, start: u64, length: u64) -> i64 {
    if index >= MAX_RUNTIME_TASKS {
        return ABI_INVALID_ARGUMENT;
    }
    let runtime_pointer = unsafe { addr_of_mut!(RUNTIME_TASKS).cast::<RuntimeTask>().add(index) };
    let runtime = unsafe { &mut *runtime_pointer };
    if runtime.task_id.get() != task_id
        || runtime.cr3 == 0
        || !unsafe { addr_of!(NX_ENABLED).read() }
    {
        return ABI_INVALID_ARGUMENT;
    }
    match runtime.mmap_state.region_is_read_only(start, length) {
        Some(false) => {}
        Some(true) | None => {
            #[cfg(northstar_mmap_protection_test)]
            unsafe {
                if task_id == 2
                    && runtime.mmap_state.region_is_read_only(start, length) == Some(true)
                {
                    addr_of_mut!(OBSERVED_MMAP_PROTECTION_REPEAT_DENIED).write(true);
                } else if task_id == 2
                    && start == USER_MMAP_BASE + PAGE_SIZE as u64
                    && length == PAGE_SIZE as u64
                    && runtime
                        .mmap_state
                        .region_is_read_only(USER_MMAP_BASE, 2 * PAGE_SIZE as u64)
                        == Some(false)
                {
                    addr_of_mut!(OBSERVED_MMAP_PROTECTION_INVALID_REJECTED).write(true);
                }
            }
            serial_write(b"NORTHSTAR_MMAP_PROTECT_CALL task=");
            serial_write_u32(task_id);
            serial_write(b" addr=");
            serial_write_hex(start);
            serial_write(b" length=");
            serial_write_hex(length);
            serial_write(
                if runtime.mmap_state.region_is_read_only(start, length) == Some(true) {
                    b" status=invalid errno=-22 reason=already_read_only\r\n"
                } else {
                    b" status=invalid errno=-22 reason=not_exact_region\r\n"
                },
            );
            return ABI_INVALID_ARGUMENT;
        }
    }

    let page_count = match usize::try_from(length / PAGE_SIZE as u64) {
        Ok(count) if count != 0 && count <= MAX_MMAP_PAGES => count,
        _ => return ABI_INVALID_ARGUMENT,
    };
    let Some(end) = start.checked_add(length) else {
        return ABI_INVALID_ARGUMENT;
    };
    if start < USER_MMAP_BASE || end > USER_MMAP_END {
        return ABI_INVALID_ARGUMENT;
    }

    // Validate the live CR3 and the existing mmap PDE before examining leaves.
    // A missing mmap table is valid only when the directory entry is still zero.
    if active_anonymous_leaf(runtime, USER_HEAP_START, false).is_none() {
        return ABI_INVALID_ARGUMENT;
    }
    let directory = runtime.owned_frames.addresses[2] as *const u64;
    let directory_index = ((USER_MMAP_BASE >> 21) & 0x1ff) as usize;
    let directory_entry = unsafe { directory.add(directory_index).read_volatile() };
    #[cfg(northstar_mmap_protection_test)]
    let (code_leaf, code_entry_before) = {
        let code_pde_index = ((USER_BASE >> 21) & 0x1ff) as usize;
        let code_pde = unsafe { directory.add(code_pde_index).read_volatile() };
        let code_table_frame = code_pde & PAGE_TABLE_ADDRESS_MASK;
        let code_table_valid = code_pde & 0x7 == 0x7
            && code_pde & PAGE_HUGE == 0
            && code_table_frame != 0
            && runtime.owned_frames.count <= MAX_TASK_OWNED_FRAMES
            && runtime.owned_frames.addresses[..runtime.owned_frames.count]
                .contains(&code_table_frame)
            && frame_allocator_mut().is_allocated_address(code_table_frame);
        if !code_table_valid {
            return ABI_INVALID_ARGUMENT;
        }
        let code_index = ((USER_BASE >> 12) & 0x1ff) as usize;
        let code_leaf = unsafe { (code_table_frame as *const u64).add(code_index) };
        let code_entry = unsafe { code_leaf.read_volatile() };
        let code_frame = code_entry & PAGE_TABLE_ADDRESS_MASK;
        if code_entry & 0x5 != 0x5
            || code_entry & (1 << 63) != 0
            || code_frame == 0
            || !runtime.owned_frames.addresses[..runtime.owned_frames.count].contains(&code_frame)
            || !frame_allocator_mut().is_allocated_address(code_frame)
        {
            return ABI_INVALID_ARGUMENT;
        }
        (code_leaf, code_entry)
    };
    let page_table = if runtime.mmap_page_table_frame == 0 {
        if directory_entry != 0 {
            return ABI_INVALID_ARGUMENT;
        }
        None
    } else {
        if active_anonymous_leaf(runtime, start, true).is_none() {
            return ABI_INVALID_ARGUMENT;
        }
        Some(runtime.mmap_page_table_frame as *mut u64)
    };

    let nx_enabled = unsafe { addr_of!(NX_ENABLED).read() };
    let mut physical_frames = [0u64; MAX_MMAP_PAGES];
    let mut downgraded_entries = [0u64; MAX_MMAP_PAGES];
    let mut changed_pages = 0usize;
    for offset in 0..page_count {
        let Some(page_address) = start.checked_add((offset as u64) * PAGE_SIZE as u64) else {
            return ABI_INVALID_ARGUMENT;
        };
        let Some(physical_frame) = runtime.mmap_state.physical_for_page(page_address) else {
            return ABI_INVALID_ARGUMENT;
        };
        let leaf = if let Some(page_table) = page_table {
            let leaf_index = ((page_address - USER_MMAP_BASE) / PAGE_SIZE as u64) as usize;
            if leaf_index >= 512 {
                return ABI_INVALID_ARGUMENT;
            }
            unsafe { page_table.add(leaf_index).read_volatile() }
        } else {
            0
        };
        if physical_frame == 0 {
            if leaf != 0 {
                return ABI_INVALID_ARGUMENT;
            }
            continue;
        }
        if page_table.is_none()
            || runtime.owned_frames.count > MAX_TASK_OWNED_FRAMES
            || !runtime.owned_frames.addresses[..runtime.owned_frames.count]
                .contains(&physical_frame)
            || anonymous_owned_frame_occurrences(runtime, physical_frame) != Some(1)
            || !frame_allocator_mut().is_allocated_address(physical_frame)
        {
            return ABI_INVALID_ARGUMENT;
        }
        let Some(read_only_leaf) = user_leaf_read_only_entry(leaf, physical_frame, nx_enabled)
        else {
            return ABI_INVALID_ARGUMENT;
        };
        physical_frames[offset] = physical_frame;
        downgraded_entries[offset] = read_only_leaf;
        changed_pages += 1;
    }

    // Every region page and every committed PTE has passed validation. Only now
    // change leaves, invalidate each affected translation, and commit metadata.
    if let Some(page_table) = page_table {
        for offset in 0..page_count {
            if physical_frames[offset] == 0 {
                continue;
            }
            let page_address = start + offset as u64 * PAGE_SIZE as u64;
            let leaf_index = ((page_address - USER_MMAP_BASE) / PAGE_SIZE as u64) as usize;
            unsafe {
                page_table
                    .add(leaf_index)
                    .write_volatile(downgraded_entries[offset]);
                asm!("invlpg [{}]", in(reg) page_address, options(nostack, preserves_flags));
            }
        }
    }
    #[cfg(northstar_mmap_protection_test)]
    if task_id == 2 && unsafe { code_leaf.read_volatile() } != code_entry_before {
        let code_entry_after = unsafe { code_leaf.read_volatile() };
        serial_write(b"NORTHSTAR_KERNEL_FAIL mmap_protection_changed_code_pte\r\n");
        serial_write(b"NORTHSTAR_MMAP_PROTECT_CODE_PTE_DELTA before=");
        serial_write_hex(code_entry_before);
        serial_write(b" after=");
        serial_write_hex(code_entry_after);
        serial_write(b" leaf=");
        serial_write_hex(code_leaf as u64);
        serial_write(b" mmap_table=");
        serial_write_hex(runtime.mmap_page_table_frame);
        serial_write(b"\r\n");
        exit_qemu(0x11);
    }
    if !runtime.mmap_state.protect_read_only(start, length) {
        serial_write(b"NORTHSTAR_KERNEL_FAIL mmap_protection_commit_after_preflight\r\n");
        exit_qemu(0x11);
    }
    #[cfg(northstar_mmap_protection_test)]
    if task_id == 2 {
        unsafe { addr_of_mut!(OBSERVED_MMAP_PROTECTION_PROTECT_OK).write(true) };
        serial_write(b"NORTHSTAR_MMAP_PROTECT_CODE_PTE_UNCHANGED task=2 present_user_exec=1\r\n");
    }
    serial_write(b"NORTHSTAR_MMAP_PROTECT_CALL task=");
    serial_write_u32(task_id);
    serial_write(b" addr=");
    serial_write_hex(start);
    serial_write(b" length=");
    serial_write_hex(length);
    serial_write(b" status=ok policy=ro_nx pages=");
    serial_write_u32(page_count as u32);
    serial_write(b" ptes_downgraded=");
    serial_write_u32(changed_pages as u32);
    serial_write(b" invlpg=per_changed_page\r\n");
    0
}

fn handle_munmap(index: usize, task_id: u32, start: u64, length: u64) -> i64 {
    let mut runtime = runtime_task(index);
    if runtime.task_id.get() != task_id || runtime.cr3 == 0 {
        return ABI_INVALID_ARGUMENT;
    }
    match release_anonymous_mmap(&mut runtime, start, length) {
        Ok(released_pages) => {
            unsafe {
                addr_of_mut!(RUNTIME_TASKS)
                    .cast::<RuntimeTask>()
                    .add(index)
                    .write(runtime);
            }
            serial_write(b"NORTHSTAR_MUNMAP_CALL task=");
            serial_write_u32(task_id);
            serial_write(b" addr=");
            serial_write_hex(start);
            serial_write(b" length=");
            serial_write_hex(length);
            serial_write(b" status=ok frames_released=");
            serial_write_u32(released_pages as u32);
            serial_write(b" exact=1 zeroed=1\r\n");
            0
        }
        Err(error) => {
            serial_write(b"NORTHSTAR_MUNMAP_CALL task=");
            serial_write_u32(task_id);
            serial_write(b" addr=");
            serial_write_hex(start);
            serial_write(b" length=");
            serial_write_hex(length);
            serial_write(b" status=invalid errno=-22\r\n");
            mapping_error_errno(error)
        }
    }
}

#[cfg(northstar_fat16_boot)]
fn tcp_socket_receive_to_user(
    index: usize,
    task_id: u32,
    handle: u64,
    address: u64,
    capacity: usize,
    wait_all: bool,
) -> i64 {
    if capacity > tcp::MAX_STREAM_BYTES {
        return ABI_MESSAGE_TOO_LARGE;
    }
    if capacity == 0 {
        return 0;
    }
    if !user_range_is_accessible(index, address, capacity, true) {
        return ABI_BAD_ADDRESS;
    }
    if wait_all {
        let ready = os_network::tcp_socket_wait_receive_available(task_id, handle, capacity);
        if ready < 0 {
            return ready;
        }
    }

    let mut payload = [0u8; TCP_SOCKET_SYSCALL_CHUNK_BYTES];
    let mut offset = 0usize;
    loop {
        let chunk_length = (capacity - offset).min(payload.len());
        let received =
            os_network::tcp_socket_receive_peek(task_id, handle, &mut payload[..chunk_length]);
        if received < 0 {
            return if offset == 0 { received } else { offset as i64 };
        }
        if received == 0 {
            return offset as i64;
        }
        let received = received as usize;
        let Some(destination) = address.checked_add(offset as u64) else {
            return if offset == 0 {
                ABI_BAD_ADDRESS
            } else {
                offset as i64
            };
        };
        if !copy_to_user(index, destination, &payload[..received]) {
            return if offset == 0 {
                ABI_BAD_ADDRESS
            } else {
                offset as i64
            };
        }
        let committed = os_network::tcp_socket_receive_commit(task_id, handle, received);
        if committed < 0 || committed as usize != received {
            return if offset == 0 {
                committed
            } else {
                offset as i64
            };
        }
        offset += received;
        if !wait_all || received != chunk_length || offset == capacity {
            return offset as i64;
        }
    }
}

fn handle_syscall(frame: &mut TrapFrame) -> *mut TrapFrame {
    let index = current_index();
    let task_id = current_id();
    match frame.rax {
        SYS_REPORT => {
            #[cfg(northstar_user_fault_test)]
            if frame.rdi == 31 && matches!(task_id, 8 | 9 | 10) {
                let expected_rip = unsafe { addr_of!(OBSERVED_FAULT_EXPECTED_RIP).read() };
                if frame.rsi == 0
                    || expected_rip != 0
                    || (task_id == 10
                        && (frame.rflags & RFLAGS_ALIGNMENT_MASK == 0
                            || frame.rdx & 7 != 1
                            || frame.rdx < USER_BASE
                            || frame.rdx >= USER_HEAP_START))
                {
                    serial_write(b"NORTHSTAR_KERNEL_FAIL sync_exception_expected_rip_state task=");
                    serial_write_u32(task_id);
                    serial_write(b"\r\n");
                    exit_qemu(0x11);
                }
                unsafe { addr_of_mut!(OBSERVED_FAULT_EXPECTED_RIP).write(frame.rsi) };
                if task_id == 10 {
                    unsafe { addr_of_mut!(OBSERVED_ALIGNMENT_CHECK_ADDRESS).write(frame.rdx) };
                    serial_write(b"NORTHSTAR_ALIGNMENT_CHECK_PROBE task=10 address=");
                    serial_write_hex(frame.rdx);
                    serial_write(b" modulo8=1 saved_rflags_ac=1\r\n");
                }
            }
            #[cfg(northstar_mmap_protection_test)]
            if index == 0 && frame.rdi == 16 {
                if frame.rsi < USER_BASE
                    || frame.rsi >= USER_ELF_WINDOW_END
                    || frame.rdx != USER_MMAP_BASE
                    || unsafe { addr_of!(OBSERVED_MMAP_PROTECTION_EXPECTED_RIP).read() } != 0
                {
                    serial_write(b"NORTHSTAR_KERNEL_FAIL mmap_protection_expected_rip_state\r\n");
                    exit_qemu(0x11);
                }
                unsafe {
                    addr_of_mut!(OBSERVED_MMAP_PROTECTION_EXPECTED_RIP).write(frame.rsi);
                }
                serial_write(b"NORTHSTAR_MMAP_PROTECTION_EXPECTED_FAULT task=");
                serial_write_u32(task_id);
                serial_write(b" rip=");
                serial_write_hex(frame.rsi);
                serial_write(b" va=");
                serial_write_hex(frame.rdx);
                serial_write(b"\r\n");
                frame.rax = 0;
                return frame as *mut TrapFrame;
            }
            #[cfg(northstar_mmap_protection_test)]
            if index == 1 && frame.rdi == 15 {
                if unsafe { addr_of!(OBSERVED_MMAP_PROTECTION_FAULT_VERIFIED).read() } {
                    if unsafe { addr_of!(OBSERVED_MMAP_PROTECTION_SIBLING_AFTER_FAULT).read() } {
                        serial_write(
                            b"NORTHSTAR_KERNEL_FAIL mmap_protection_sibling_marker_duplicate\r\n",
                        );
                        exit_qemu(0x11);
                    }
                    unsafe {
                        addr_of_mut!(OBSERVED_MMAP_PROTECTION_SIBLING_AFTER_FAULT).write(true);
                    }
                    serial_write(b"NORTHSTAR_MMAP_PROTECTION_SIBLING_AFTER_FAULT task=");
                    serial_write_u32(task_id);
                    serial_write(b" fault_task=2 continued=1\r\n");
                    frame.rax = 0;
                } else {
                    frame.rax = ABI_INVALID_STATE as u64;
                }
                return frame as *mut TrapFrame;
            }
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
                    if task_id == 2 {
                        serial_write(b"NORTHSTAR_FAT16_ABI_EARLY_EXIT task=2 code=");
                        serial_write_u32(frame.rdi as u32);
                        serial_write(b"\r\n");
                        exit_qemu(0x11);
                    }
                    #[cfg(northstar_fat16_boot)]
                    os_network::tcp_socket_cleanup(task_id);
                    #[cfg(northstar_fat16_boot)]
                    os_network::udp_socket_cleanup(task_id);
                    #[cfg(northstar_fat16_user_abi_test)]
                    let fs_exit_cleanup_count = clear_task_file_descriptors(index, b"exit");
                    #[cfg(all(northstar_fat16_boot, not(northstar_fat16_user_abi_test)))]
                    let _ = clear_task_file_descriptors(index, b"exit");
                    #[cfg(northstar_fat16_user_abi_test)]
                    if task_id == 3 {
                        let runtime_after_exit = runtime_task(index);
                        if fs_exit_cleanup_count != 0 || runtime_after_exit.file_table.count() != 0
                        {
                            serial_write(b"NORTHSTAR_KERNEL_FAIL fs_exit_cleanup_state\r\n");
                            exit_qemu(0x11);
                        }
                        unsafe { addr_of_mut!(OBSERVED_FS_EXIT_CLEANUP).write(true) };
                        serial_write(
                            b"NORTHSTAR_FS_EXIT_CLEANUP_OK task=3 descriptors=0 remaining=0\r\n",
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
                Some(Ok(KernelReply::TaskTerminated(terminated))) => {
                    #[cfg(northstar_fat16_boot)]
                    os_network::tcp_socket_cleanup(terminated.get());
                    #[cfg(northstar_fat16_boot)]
                    os_network::udp_socket_cleanup(terminated.get());
                    serial_write(b"NORTHSTAR_KERNEL_FAIL untrusted_terminate_succeeded\r\n");
                    frame.rax = ABI_INVALID_STATE as u64;
                    frame as *mut TrapFrame
                }
                Some(Ok(_)) => {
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
        SYS_BRK => {
            let mut runtime = runtime_task(index);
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
        SYS_MMAP => {
            frame.rax = handle_mmap(index, task_id, frame.rdi, frame.rsi) as u64;
            frame as *mut TrapFrame
        }
        SYS_MUNMAP => {
            frame.rax = handle_munmap(index, task_id, frame.rdi, frame.rsi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(any(northstar_fat16_boot, northstar_mmap_protection_test))]
        SYS_MMAP_PROTECT_READ_ONLY => {
            frame.rax = handle_mmap_protect_read_only(index, task_id, frame.rdi, frame.rsi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_OPEN => {
            frame.rax = handle_fs_open(index, frame.rdi) as u64;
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
        SYS_NET_PING => {
            if !os_root_shell_network_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_PING_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" reason=not_os_root_shell\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                frame.rax = os_network::ping(index, frame.rdi) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_UDP_SEND => {
            if !os_root_shell_network_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_UDP_SEND_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" reason=not_os_root_shell\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                frame.rax = os_network::udp_send(index, frame.rdi) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_UDP_RECV => {
            if !os_root_shell_network_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_UDP_RECV_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" reason=not_os_root_shell\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                frame.rax = os_network::udp_receive(index, frame.rdi, frame.rsi, frame.rdx) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_TCP_ECHO => {
            if !os_root_shell_network_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_TCP_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" reason=not_os_root_shell\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                frame.rax = os_network::tcp_echo(index, frame.rdi) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_TCP_SERVE => {
            if !os_root_shell_network_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_TCP_SERVER_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" reason=not_os_root_shell\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                frame.rax = os_network::tcp_serve(index, frame.rdi) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_TCP_SOCKET_CONNECT => {
            if !os_root_tcp_client_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_TCP_USER_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" operation=connect reason=");
                serial_write(os_root_tcp_denial_reason(index, task_id));
                serial_write(b"\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else if frame.rsi >> 16 != 0 {
                frame.rax = ABI_INVALID_ARGUMENT as u64;
            } else {
                frame.rax = os_network::tcp_socket_connect(
                    task_id,
                    (frame.rdi as u32).to_be_bytes(),
                    frame.rsi as u16,
                ) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_TCP_SOCKET_SEND => {
            if !os_root_tcp_stream_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_TCP_USER_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" operation=send reason=");
                serial_write(os_root_tcp_denial_reason(index, task_id));
                serial_write(b"\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else if frame.rdx == 0 {
                frame.rax = ABI_INVALID_ARGUMENT as u64;
            } else if frame.rdx as usize > tcp::MAX_STREAM_BYTES {
                frame.rax = ABI_MESSAGE_TOO_LARGE as u64;
            } else {
                let length = frame.rdx as usize;
                let mut payload = [0u8; tcp::MAX_STREAM_BYTES];
                if !copy_from_user(index, frame.rsi, &mut payload[..length]) {
                    frame.rax = ABI_BAD_ADDRESS as u64;
                } else {
                    frame.rax =
                        os_network::tcp_socket_send(task_id, frame.rdi, &payload[..length]) as u64;
                }
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_TCP_SOCKET_RECV => {
            if !os_root_tcp_stream_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_TCP_USER_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" operation=recv reason=");
                serial_write(os_root_tcp_denial_reason(index, task_id));
                serial_write(b"\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                frame.rax = tcp_socket_receive_to_user(
                    index,
                    task_id,
                    frame.rdi,
                    frame.rsi,
                    frame.rdx as usize,
                    false,
                ) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_TCP_SOCKET_RECV_WAITALL => {
            if !os_root_tcp_stream_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_TCP_USER_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" operation=recv_waitall reason=");
                serial_write(os_root_tcp_denial_reason(index, task_id));
                serial_write(b"\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                frame.rax = tcp_socket_receive_to_user(
                    index,
                    task_id,
                    frame.rdi,
                    frame.rsi,
                    frame.rdx as usize,
                    true,
                ) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_TCP_SOCKET_SHUTDOWN_WRITE => {
            if !os_root_tcp_stream_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_TCP_USER_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" operation=shutdown_write reason=");
                serial_write(os_root_tcp_denial_reason(index, task_id));
                serial_write(b"\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                frame.rax = os_network::tcp_socket_shutdown_write(task_id, frame.rdi) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_TCP_SOCKET_CLOSE => {
            if !os_root_tcp_stream_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_TCP_USER_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" operation=close reason=");
                serial_write(os_root_tcp_denial_reason(index, task_id));
                serial_write(b"\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                frame.rax = os_network::tcp_socket_close(task_id, frame.rdi) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_TCP_SOCKET_BIND => {
            if !os_root_tcp_server_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_TCP_USER_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" operation=bind reason=");
                serial_write(os_root_tcp_denial_reason(index, task_id));
                serial_write(b"\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else if frame.rdi >> 32 != 0 || frame.rsi >> 16 != 0 {
                frame.rax = ABI_INVALID_ARGUMENT as u64;
            } else {
                frame.rax = os_network::tcp_socket_bind(
                    task_id,
                    (frame.rdi as u32).to_be_bytes(),
                    frame.rsi as u16,
                ) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_TCP_SOCKET_LISTEN => {
            if !os_root_tcp_server_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_TCP_USER_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" operation=listen reason=");
                serial_write(os_root_tcp_denial_reason(index, task_id));
                serial_write(b"\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                frame.rax = os_network::tcp_socket_listen(task_id, frame.rdi, frame.rsi) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_TCP_SOCKET_ACCEPT => {
            if !os_root_tcp_server_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_TCP_USER_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" operation=accept reason=");
                serial_write(os_root_tcp_denial_reason(index, task_id));
                serial_write(b"\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                frame.rax = os_network::tcp_socket_accept(task_id, frame.rdi) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_TCP_SOCKET_CLOSE_LISTENER => {
            if !os_root_tcp_server_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_TCP_USER_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" operation=close_listener reason=");
                serial_write(os_root_tcp_denial_reason(index, task_id));
                serial_write(b"\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                frame.rax = os_network::tcp_socket_close_listener(task_id, frame.rdi) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_UDP_SOCKET_OPEN => {
            if !os_root_udp_api_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_UDP_USER_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" operation=open reason=not_root_service_task\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                frame.rax = os_network::udp_socket_open(task_id) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_UDP_SOCKET_BIND => {
            if !os_root_udp_api_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_UDP_USER_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" operation=bind reason=not_root_service_task\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else if frame.rsi >> 32 != 0 || frame.rdx >> 16 != 0 {
                frame.rax = ABI_INVALID_ARGUMENT as u64;
            } else {
                frame.rax = os_network::udp_socket_bind(
                    task_id,
                    frame.rdi,
                    (frame.rsi as u32).to_be_bytes(),
                    frame.rdx as u16,
                ) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_UDP_SOCKET_SENDTO => {
            if !os_root_udp_api_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_UDP_USER_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" operation=sendto reason=not_root_service_task\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else if frame.rsi >> 32 != 0 || frame.rdx >> 16 != 0 {
                frame.rax = ABI_INVALID_ARGUMENT as u64;
            } else if frame.r8 as usize > 512 {
                frame.rax = ABI_MESSAGE_TOO_LARGE as u64;
            } else {
                let length = frame.r8 as usize;
                let mut payload = [0u8; 512];
                if length != 0 && !copy_from_user(index, frame.r10, &mut payload[..length]) {
                    frame.rax = ABI_BAD_ADDRESS as u64;
                } else {
                    frame.rax = os_network::udp_socket_sendto(
                        task_id,
                        frame.rdi,
                        (frame.rsi as u32).to_be_bytes(),
                        frame.rdx as u16,
                        &payload[..length],
                    ) as u64;
                }
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_UDP_SOCKET_RECVFROM => {
            if !os_root_udp_api_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_UDP_USER_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" operation=recvfrom reason=not_root_service_task\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else if frame.rdx == 0 {
                frame.rax = ABI_INVALID_ARGUMENT as u64;
            } else if frame.rdx as usize > 512 {
                frame.rax = ABI_MESSAGE_TOO_LARGE as u64;
            } else {
                let capacity = frame.rdx as usize;
                if !user_range_is_accessible(index, frame.rsi, capacity, true)
                    || !user_range_is_accessible(index, frame.r10, 4, true)
                    || !user_range_is_accessible(index, frame.r8, 2, true)
                {
                    frame.rax = ABI_BAD_ADDRESS as u64;
                } else {
                    let mut payload = [0u8; 512];
                    match os_network::udp_socket_receivefrom(
                        task_id,
                        frame.rdi,
                        &mut payload[..capacity],
                    ) {
                        Ok((source_ip, source_port, length)) => {
                            let ip_word = u32::from_be_bytes(source_ip).to_ne_bytes();
                            let port_word = source_port.to_ne_bytes();
                            if !copy_to_user(index, frame.rsi, &payload[..length])
                                || !copy_to_user(index, frame.r10, &ip_word)
                                || !copy_to_user(index, frame.r8, &port_word)
                            {
                                frame.rax = ABI_BAD_ADDRESS as u64;
                            } else {
                                frame.rax = length as u64;
                            }
                        }
                        Err(error) => frame.rax = error as u64,
                    }
                }
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_UDP_SOCKET_CLOSE => {
            if !os_root_udp_api_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_UDP_USER_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" operation=close reason=not_root_service_task\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                frame.rax = os_network::udp_socket_close(task_id, frame.rdi) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_CONFIG_SNAPSHOT => {
            if !os_root_udp_api_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_CONFIG_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" reason=not_root_service_task\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                let snapshot_size = size_of::<os_network::NetworkConfigSnapshot>();
                if frame.rsi < snapshot_size as u64 {
                    frame.rax = ABI_INVALID_ARGUMENT as u64;
                } else {
                    let snapshot = os_network::network_config_snapshot();
                    let bytes = unsafe {
                        from_raw_parts(
                            (&snapshot as *const os_network::NetworkConfigSnapshot).cast::<u8>(),
                            snapshot_size,
                        )
                    };
                    let copied = copy_to_user(index, frame.rdi, bytes);
                    frame.rax = if copied { 0 } else { ABI_BAD_ADDRESS } as u64;
                }
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_DHCP => {
            if !os_root_shell_network_authorized(index, task_id)
                && !os_root_http_get_network_authorized(index, task_id)
            {
                serial_write(b"NORTHSTAR_NET_DHCP_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" reason=not_authorized_root_network_task\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                frame.rax = os_network::dhcp() as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_DNS_RESOLVE_A => {
            if !os_root_shell_network_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_DNS_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" reason=not_os_root_shell\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                frame.rax = os_network::resolve_a(index, frame.rdi) as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_NET_ROUTE_STATUS => {
            if !os_root_shell_network_authorized(index, task_id) {
                serial_write(b"NORTHSTAR_NET_ROUTE_STATUS_DENIED task=");
                serial_write_u32(task_id);
                serial_write(b" reason=not_os_root_shell\r\n");
                frame.rax = ABI_PERMISSION_DENIED as u64;
            } else {
                frame.rax = os_network::route_status() as u64;
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FAT32_STAT => {
            frame.rax = handle_fat32_stat(index, frame.rdi, frame.rsi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FAT32_PREAD => {
            frame.rax =
                handle_fat32_pread(index, frame.rdi, frame.rsi, frame.rdx, frame.rcx) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FAT32_READDIR_UNICODE => {
            match handle_fat32_readdir_unicode(index, frame.rdi, frame.rsi, frame.rdx, frame.rcx) {
                Ok((count, next_cursor)) => {
                    frame.rax = count as u64;
                    frame.rcx = next_cursor;
                }
                Err(error) => frame.rax = error as u64,
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FAT32_CREATE => {
            frame.rax = handle_fat32_create(index, frame.rdi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FAT32_PWRITE => {
            frame.rax =
                handle_fat32_pwrite(index, frame.rdi, frame.rsi, frame.rdx, frame.rcx) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FAT32_UNLINK => {
            frame.rax = handle_fat32_unlink(index, frame.rdi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FAT32_MKDIR => {
            frame.rax = handle_fat32_mkdir(index, frame.rdi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FAT32_RMDIR => {
            frame.rax = handle_fat32_rmdir(index, frame.rdi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FAT32_REMOVE_TREE => {
            frame.rax = handle_fat32_remove_tree(index, frame.rdi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FAT32_RENAME => {
            frame.rax = handle_fat32_rename(index, frame.rdi, frame.rsi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_LIST => {
            frame.rax = handle_fs_list(index, frame.rdi, frame.rsi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_READDIR => {
            match handle_fs_readdir(index, frame.rdi, frame.rsi, frame.rdx, frame.rcx) {
                Ok((count, next_cursor)) => {
                    frame.rax = count as u64;
                    frame.rcx = next_cursor;
                }
                Err(error) => frame.rax = error as u64,
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_READDIR_LONG => {
            match handle_fs_readdir_long(index, frame.rdi, frame.rsi, frame.rdx, frame.rcx) {
                Ok((count, next_cursor)) => {
                    frame.rax = count as u64;
                    frame.rcx = next_cursor;
                }
                Err(error) => frame.rax = error as u64,
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_READDIR_UNICODE => {
            match handle_fs_readdir_unicode(index, frame.rdi, frame.rsi, frame.rdx, frame.rcx) {
                Ok((count, next_cursor)) => {
                    frame.rax = count as u64;
                    frame.rcx = next_cursor;
                }
                Err(error) => frame.rax = error as u64,
            }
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
        SYS_FS_APPEND_OPEN => {
            frame.rax = handle_fs_append_open(index, frame.rdi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_TRUNCATE => {
            frame.rax = handle_fs_truncate(index, frame.rdi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_CHMOD => {
            frame.rax = handle_fs_chmod(index, frame.rdi, frame.rsi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_MKDIR => {
            frame.rax = handle_fs_mkdir(index, frame.rdi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_MKDIRS => {
            frame.rax = handle_fs_mkdirs(index, frame.rdi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_UNLINK => {
            frame.rax = handle_fs_unlink(index, frame.rdi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_RMDIR => {
            frame.rax = handle_fs_rmdir(index, frame.rdi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_REMOVE_TREE => {
            frame.rax = handle_fs_remove_tree(index, frame.rdi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_COPY_TREE => {
            frame.rax = handle_fs_copy_tree(index, frame.rdi, frame.rsi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_CHDIR => {
            frame.rax = handle_fs_chdir(index, frame.rdi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_GETCWD => {
            frame.rax = handle_fs_getcwd(index, frame.rdi, frame.rsi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_SPACE => {
            match handle_fs_space(index) {
                Ok(space) => {
                    frame.rax = space.free_bytes;
                    frame.rdx = space.total_bytes;
                    frame.rcx = u64::from(space.free_clusters);
                }
                Err(error) => frame.rax = error as u64,
            }
            frame as *mut TrapFrame
        }
        #[cfg(northstar_fat16_boot)]
        SYS_FS_RENAME => {
            frame.rax = handle_fs_rename(index, frame.rdi, frame.rsi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
        SYS_ACPI_REBOOT => {
            frame.rax = handle_acpi_power_syscall(index, task_id, true) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
        SYS_ACPI_POWEROFF => {
            frame.rax = handle_acpi_power_syscall(index, task_id, false) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
        SYS_RTC_READ => {
            frame.rax = handle_rtc_read(index, frame.rdi, frame.rsi) as u64;
            frame as *mut TrapFrame
        }
        #[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
        SYS_MONOTONIC_TICKS => {
            frame.rax = unsafe { kernel_mut().timer_ticks() };
            frame as *mut TrapFrame
        }
        #[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
        SYS_SLEEP_UNTIL => {
            // int 0x80 is an interrupt gate, so no timer IRQ can advance the
            // clock between this comparison and SleepSelf's deadline insert.
            let result = {
                let kernel = unsafe { kernel_mut() };
                let now = kernel.timer_ticks();
                if frame.rdi <= now {
                    None
                } else {
                    Some(dispatch_from_trap(
                        kernel,
                        task_id,
                        Syscall::SleepSelf {
                            ticks: frame.rdi - now,
                        },
                    ))
                }
            };
            match result {
                None => {
                    frame.rax = 0;
                    frame as *mut TrapFrame
                }
                Some(Ok(KernelReply::TaskBlocked(_))) => {
                    frame.rax = 0;
                    schedule_after_current(frame)
                }
                Some(Err(error)) => {
                    frame.rax = syscall_error(error) as u64;
                    frame as *mut TrapFrame
                }
                _ => {
                    frame.rax = ABI_INVALID_STATE as u64;
                    frame as *mut TrapFrame
                }
            }
        }
        #[cfg(northstar_fat16_boot)]
        SYS_PROCESS_SPAWN => {
            #[cfg(northstar_fat16_process_test)]
            let free_before = frame_allocator_mut().free_count();
            #[cfg(northstar_fat16_process_test)]
            let slots_before = process_test_slot_snapshot();
            let result = {
                let kernel = unsafe { kernel_mut() };
                spawn_fat16_child(kernel, index, frame.rdi, frame.rsi, frame.rdx)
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
        SYS_PROCESS_WAIT => {
            if frame.rdi >> 32 != 0 {
                frame.rax = ABI_INVALID_ARGUMENT as u64;
                return frame as *mut TrapFrame;
            }
            let child_raw = frame.rdi as u32;
            let result = {
                let kernel = unsafe { kernel_mut() };
                task_id_from_raw(kernel, child_raw).map(|child_task_id| {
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
                    #[cfg(northstar_fat16_boot)]
                    os_network::tcp_socket_cleanup(child_record.id.get());
                    #[cfg(northstar_fat16_boot)]
                    os_network::udp_socket_cleanup(child_record.id.get());
                    let child_index =
                        unsafe { addr_of!(RUNTIME_TASKS).read() }
                            .iter()
                            .position(|runtime| {
                                runtime.task_id == child_record.id && runtime.dynamic_child
                            });
                    let Some(child_index) = child_index else {
                        frame.rax = ABI_INVALID_STATE as u64;
                        return frame as *mut TrapFrame;
                    };
                    let mut child_runtime = runtime_task(child_index);
                    if child_runtime.cr3 == 0 || child_runtime.owned_frames.count == 0 {
                        serial_write(b"NORTHSTAR_KERNEL_FAIL waited_child_missing_resources\r\n");
                        exit_qemu(0x11);
                    }
                    let reaped = {
                        let kernel = unsafe { kernel_mut() };
                        root_dispatch(
                            kernel,
                            Syscall::ReapTask {
                                task_id: child_record.id,
                            },
                        )
                    };
                    if !matches!(reaped, Ok(KernelReply::TaskReaped(_))) {
                        serial_write(b"NORTHSTAR_KERNEL_FAIL waited_child_reap_rejected\r\n");
                        exit_qemu(0x11);
                    }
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
        _ => {
            serial_write(b"NORTHSTAR_SYSCALL_REJECTED unsupported_number\r\n");
            frame.rax = ABI_UNSUPPORTED as u64;
            frame as *mut TrapFrame
        }
    }
}

#[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
fn initialize_rtc_century_register_cache() {
    // kernel_main calls this immediately after CLI and before tasks/syscalls.
    let century_register = unsafe { acpi_power::discover_century_register() };
    RTC_CENTURY_REGISTER_CACHE.store(century_register.unwrap_or(0), Ordering::Release);
    serial_write(
        b"NORTHSTAR_RTC_CENTURY_CACHE initialized=1 source=unique_checksum_valid_fadt index=",
    );
    match century_register {
        Some(index) => serial_write_u32(u32::from(index)),
        None => serial_write(b"none"),
    }
    serial_write(b" syscall_rescan=0 irq_disabled=1\r\n");
}

#[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
fn handle_rtc_read(index: usize, output_address: u64, capacity: u64) -> i64 {
    if capacity != RTC_USER_ABI_BYTES as u64 {
        return ABI_INVALID_ARGUMENT;
    }
    if !user_range_is_accessible(index, output_address, RTC_USER_ABI_BYTES, true) {
        return ABI_BAD_ADDRESS;
    }

    // The century hint was validated and cached during IRQ-disabled startup;
    // this interrupt-disabled syscall path never scans firmware ACPI memory.
    // RTC fields are not POSIX UTC unless firmware/platform policy has actually
    // configured the RTC in UTC.
    let cached_index = RTC_CENTURY_REGISTER_CACHE.load(Ordering::Acquire);
    let century_register = (cached_index != 0).then_some(cached_index);
    let date = match rtc::read_utc(century_register) {
        Ok(date) => date,
        Err(_) => return ABI_IO_ERROR,
    };
    let year = date.year.to_le_bytes();
    let bytes = [
        year[0],
        year[1],
        date.month,
        date.day,
        date.hour,
        date.minute,
        date.second,
    ];
    if copy_to_user(index, output_address, &bytes) {
        0
    } else {
        ABI_BAD_ADDRESS
    }
}

#[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
fn handle_acpi_power_syscall(index: usize, task_id: u32, reboot: bool) -> i64 {
    if !os_root_shell_network_authorized(index, task_id) {
        serial_write(b"NORTHSTAR_POWER_DENIED op=");
        serial_write(if reboot { b"reboot" } else { b"poweroff" });
        serial_write(b" task=");
        serial_write_u32(task_id);
        serial_write(b" reason=not_os_root_shell\r\n");
        return ABI_PERMISSION_DENIED;
    }

    let controls = match unsafe { acpi_power::discover() } {
        Ok(controls) => controls,
        Err(error) => {
            serial_write(b"NORTHSTAR_POWER_DISCOVERY_FAILED reason=");
            serial_write(error.as_str().as_bytes());
            serial_write(b"\r\n");
            return ABI_INVALID_STATE;
        }
    };
    let mut io = acpi_power::X86PortIo;
    if reboot {
        serial_write(b"NORTHSTAR_POWER_REBOOT_REQUESTED\r\n");
        match controls.reboot(&mut io) {
            Ok(()) => 0,
            Err(error) => {
                serial_write(b"NORTHSTAR_POWER_REBOOT_FAILED reason=");
                serial_write(error.as_str().as_bytes());
                serial_write(b"\r\n");
                ABI_UNSUPPORTED
            }
        }
    } else {
        serial_write(b"NORTHSTAR_POWER_SHUTDOWN_REQUESTED\r\n");
        controls.shutdown(&mut io);
        0
    }
}

#[cfg(northstar_fat16_boot)]
fn os_root_shell_network_authorized(index: usize, task_id: u32) -> bool {
    if index != 0 || index >= MAX_RUNTIME_TASKS {
        return false;
    }
    let runtime = runtime_task(index);
    if runtime.task_id.get() != task_id || runtime.cr3 == 0 {
        return false;
    }
    unsafe { kernel_mut() }
        .task_record(runtime.task_id)
        .is_some_and(|record| {
            record.principal_id == ROOT_PRINCIPAL_ID
                && record.parent_task == Some(ROOT_TASK_ID)
                && record.class == TaskClass::SystemService
        })
}

#[cfg(northstar_fat16_boot)]
fn os_root_principal_network_authorized(index: usize, task_id: u32) -> bool {
    if index >= MAX_RUNTIME_TASKS {
        return false;
    }
    let runtime = runtime_task(index);
    if runtime.task_id.get() != task_id || runtime.cr3 == 0 {
        return false;
    }
    unsafe { kernel_mut() }
        .task_record(runtime.task_id)
        .is_some_and(|record| {
            record.id.get() == task_id
                && record.state == TaskState::Running
                && record.principal_id == ROOT_PRINCIPAL_ID
        })
}

#[cfg(northstar_fat16_boot)]
fn os_root_filesystem_authorized(index: usize, task_id: u32) -> bool {
    if index >= MAX_RUNTIME_TASKS {
        return false;
    }
    let runtime = runtime_task(index);
    if runtime.task_id.get() != task_id || runtime.cr3 == 0 {
        return false;
    }
    unsafe { kernel_mut() }
        .task_record(runtime.task_id)
        .is_some_and(|record| {
            record.id.get() == task_id
                && record.state == TaskState::Running
                && record.principal_id == ROOT_PRINCIPAL_ID
        })
}

#[cfg(northstar_fat16_boot)]
fn os_root_http_get_network_authorized(index: usize, task_id: u32) -> bool {
    if index >= MAX_RUNTIME_TASKS {
        return false;
    }
    let runtime = runtime_task(index);
    let root_shell = runtime_task(0);
    if runtime.task_id.get() != task_id
        || runtime.cr3 == 0
        || !runtime.dynamic_child
        || !runtime.http_get_network_capability
        || root_shell.cr3 == 0
    {
        return false;
    }
    unsafe { kernel_mut() }
        .task_record(runtime.task_id)
        .is_some_and(|record| {
            record.id.get() == task_id
                && record.state == TaskState::Running
                && record.principal_id == ROOT_PRINCIPAL_ID
                && record.parent_task == Some(root_shell.task_id)
        })
}

#[cfg(northstar_fat16_boot)]
fn os_root_udp_api_authorized(index: usize, task_id: u32) -> bool {
    os_root_shell_network_authorized(index, task_id)
        || os_root_http_get_network_authorized(index, task_id)
}

#[cfg(northstar_fat16_boot)]
fn os_root_http_serve_network_authorized(index: usize, task_id: u32) -> bool {
    if index >= MAX_RUNTIME_TASKS {
        return false;
    }
    let runtime = runtime_task(index);
    let root_shell = runtime_task(0);
    if runtime.task_id.get() != task_id
        || runtime.cr3 == 0
        || !runtime.dynamic_child
        || !runtime.http_serve_network_capability
        || root_shell.cr3 == 0
    {
        return false;
    }
    unsafe { kernel_mut() }
        .task_record(runtime.task_id)
        .is_some_and(|record| {
            record.id.get() == task_id
                && record.state == TaskState::Running
                && record.principal_id == ROOT_PRINCIPAL_ID
                && record.parent_task == Some(root_shell.task_id)
        })
}

#[cfg(northstar_fat16_boot)]
fn os_root_direct_network_authorized(index: usize, task_id: u32) -> bool {
    os_root_principal_network_authorized(index, task_id) && !runtime_task(index).dynamic_child
}

#[cfg(all(northstar_fat16_boot, northstar_tcp_user_api_test))]
fn os_root_tcp_user_api_test_child_authorized(index: usize, task_id: u32) -> bool {
    if task_id != 4 || index >= MAX_RUNTIME_TASKS {
        return false;
    }
    let runtime = runtime_task(index);
    let root_shell = runtime_task(0);
    if runtime.task_id.get() != task_id
        || runtime.cr3 == 0
        || !runtime.dynamic_child
        || root_shell.cr3 == 0
        || !os_root_shell_network_authorized(0, root_shell.task_id.get())
    {
        return false;
    }
    unsafe { kernel_mut() }
        .task_record(runtime.task_id)
        .is_some_and(|record| {
            record.id.get() == task_id
                && record.state == TaskState::Running
                && record.principal_id == ROOT_PRINCIPAL_ID
                && record.parent_task == Some(root_shell.task_id)
        })
}

#[cfg(northstar_fat16_boot)]
fn os_root_tcp_denial_reason(index: usize, task_id: u32) -> &'static [u8] {
    if os_root_principal_network_authorized(index, task_id) {
        b"capability_not_granted"
    } else {
        b"principal_not_os_root"
    }
}

#[cfg(northstar_fat16_boot)]
fn os_root_tcp_client_authorized(index: usize, task_id: u32) -> bool {
    os_root_direct_network_authorized(index, task_id)
        || os_root_http_get_network_authorized(index, task_id)
        || {
            #[cfg(northstar_tcp_user_api_test)]
            {
                os_root_tcp_user_api_test_child_authorized(index, task_id)
            }
            #[cfg(not(northstar_tcp_user_api_test))]
            {
                false
            }
        }
}

#[cfg(northstar_fat16_boot)]
fn os_root_tcp_server_authorized(index: usize, task_id: u32) -> bool {
    os_root_direct_network_authorized(index, task_id)
        || os_root_http_serve_network_authorized(index, task_id)
}

#[cfg(northstar_fat16_boot)]
fn os_root_tcp_stream_authorized(index: usize, task_id: u32) -> bool {
    os_root_direct_network_authorized(index, task_id)
        || os_root_http_get_network_authorized(index, task_id)
        || os_root_http_serve_network_authorized(index, task_id)
        || {
            #[cfg(northstar_tcp_user_api_test)]
            {
                os_root_tcp_user_api_test_child_authorized(index, task_id)
            }
            #[cfg(not(northstar_tcp_user_api_test))]
            {
                false
            }
        }
}

fn handle_user_fault(frame: &mut TrapFrame) -> *mut TrapFrame {
    let task_id = current_id();
    if !user_exception_is_contained_at_cpl(frame.vector, 3) {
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
    let mut runtime = runtime_task(index);
    if runtime.task_id.get() != task_id || task_id == ROOT_TASK_ID.get() {
        serial_write(b"NORTHSTAR_KERNEL_EXCEPTION invalid_faulting_task task=");
        serial_write_u32(task_id);
        serial_write(b"\r\n");
        exit_qemu(0x11);
    }
    #[cfg(northstar_user_fault_test)]
    if matches!(task_id, 8 | 9) {
        let expected_vector = if task_id == 8 {
            IDT_DIVIDE_ERROR_VECTOR
        } else {
            IDT_BREAKPOINT_VECTOR
        };
        let expected_rip = unsafe { addr_of!(OBSERVED_FAULT_EXPECTED_RIP).read() };
        if frame.vector != expected_vector
            || frame.error_code != 0
            || address != 0
            || expected_rip == 0
            || frame.rip != expected_rip
        {
            serial_write(b"NORTHSTAR_KERNEL_FAIL sync_exception_frame_mismatch task=");
            serial_write_u32(task_id);
            serial_write(b" vector=");
            serial_write_u32(frame.vector as u32);
            serial_write(b" error=");
            serial_write_hex(frame.error_code);
            serial_write(b" rip=");
            serial_write_hex(frame.rip);
            serial_write(b" expected_rip=");
            serial_write_hex(expected_rip);
            serial_write(b" cr2=");
            serial_write_hex(address);
            serial_write(b"\r\n");
            exit_qemu(0x11);
        }
        unsafe { addr_of_mut!(OBSERVED_FAULT_EXPECTED_RIP).write(0) };
        serial_write(b"NORTHSTAR_USER_FAULT_RIP_VERIFIED task=");
        serial_write_u32(task_id);
        serial_write(b" vector=");
        serial_write_u32(frame.vector as u32);
        serial_write(b" saved_rip=");
        serial_write_hex(frame.rip);
        serial_write(b" expected_rip=");
        serial_write_hex(expected_rip);
        serial_write(if task_id == 8 {
            b" semantics=faulting_divide_instruction\r\n"
        } else {
            b" semantics=post_int3_resume_address\r\n"
        });
    }
    #[cfg(northstar_user_fault_test)]
    if task_id == 10 {
        let expected_rip = unsafe { addr_of!(OBSERVED_FAULT_EXPECTED_RIP).read() };
        let expected_address = unsafe { addr_of!(OBSERVED_ALIGNMENT_CHECK_ADDRESS).read() };
        let cr0: u64;
        unsafe {
            asm!(
                "mov {}, cr0",
                out(reg) cr0,
                options(nomem, nostack, preserves_flags)
            )
        };
        if frame.vector != IDT_ALIGNMENT_CHECK_VECTOR
            || frame.error_code != 0
            || address != 0
            || frame.rflags & RFLAGS_ALIGNMENT_MASK == 0
            || cr0 & CR0_ALIGNMENT_MASK == 0
            || expected_rip == 0
            || frame.rip != expected_rip
            || expected_address == 0
            || expected_address & 7 != 1
        {
            serial_write(b"NORTHSTAR_KERNEL_FAIL alignment_check_frame_mismatch task=10 vector=");
            serial_write_u32(frame.vector as u32);
            serial_write(b" error=");
            serial_write_hex(frame.error_code);
            serial_write(b" saved_rflags=");
            serial_write_hex(frame.rflags);
            serial_write(b" cr0=");
            serial_write_hex(cr0);
            serial_write(b" data_address=");
            serial_write_hex(expected_address);
            serial_write(b" rip=");
            serial_write_hex(frame.rip);
            serial_write(b" expected_rip=");
            serial_write_hex(expected_rip);
            serial_write(b" cr2=");
            serial_write_hex(address);
            serial_write(b"\r\n");
            exit_qemu(0x11);
        }
        unsafe {
            addr_of_mut!(OBSERVED_FAULT_EXPECTED_RIP).write(0);
            addr_of_mut!(OBSERVED_ALIGNMENT_CHECK_ADDRESS).write(0);
        }
        serial_write(b"NORTHSTAR_USER_ALIGNMENT_CHECK_FRAME_VERIFIED task=10 vector=17 error=0 saved_rflags_ac=1 cr0_am=1 data_address=");
        serial_write_hex(expected_address);
        serial_write(b" rip=");
        serial_write_hex(frame.rip);
        serial_write(b" cr2=not_applicable\r\n");
        serial_write(b"NORTHSTAR_USER_FAULT_RIP_VERIFIED task=10 vector=17 saved_rip=");
        serial_write_hex(frame.rip);
        serial_write(b" expected_rip=");
        serial_write_hex(expected_rip);
        serial_write(b" semantics=faulting_misaligned_qword_load\r\n");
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
    if frame.vector == IDT_PAGE_FAULT_VECTOR
        && resolve_anonymous_mmap_fault(&mut runtime, address, frame.error_code)
    {
        unsafe {
            addr_of_mut!(RUNTIME_TASKS)
                .cast::<RuntimeTask>()
                .add(index)
                .write(runtime);
        }
        return frame as *mut TrapFrame;
    }
    #[cfg(northstar_mmap_protection_test)]
    if frame.vector == IDT_PAGE_FAULT_VECTOR {
        let expected_rip = unsafe { addr_of!(OBSERVED_MMAP_PROTECTION_EXPECTED_RIP).read() };
        let physical_frame = runtime
            .mmap_state
            .physical_for_page(USER_MMAP_BASE)
            .unwrap_or(0);
        let leaf = active_anonymous_leaf(&runtime, USER_MMAP_BASE, true);
        let leaf_entry = leaf.map_or(0, |entry| unsafe { entry.read_volatile() });
        let lazy = env!("NORTHSTAR_MMAP_PROTECTION_SCENARIO") == "lazy";
        let expected_word = if lazy { 0 } else { 0x1122_3344_5566_7788 };
        let ledger_safe = physical_frame != 0
            && physical_frame & (PAGE_SIZE as u64 - 1) == 0
            && runtime.owned_frames.count <= MAX_TASK_OWNED_FRAMES
            && runtime.owned_frames.addresses[..runtime.owned_frames.count]
                .contains(&physical_frame);
        let unique_owner =
            ledger_safe && anonymous_owned_frame_occurrences(&runtime, physical_frame) == Some(1);
        let allocated = unique_owner && frame_allocator_mut().is_allocated_address(physical_frame);
        let actual_word = if allocated {
            unsafe { (physical_frame as *const u64).read_volatile() }
        } else {
            u64::MAX
        };
        let valid = index == 0
            && task_id == 2
            && frame.error_code == 0x7
            && address == USER_MMAP_BASE
            && expected_rip != 0
            && frame.rip == expected_rip
            && runtime
                .mmap_state
                .region_is_read_only(USER_MMAP_BASE, 2 * PAGE_SIZE as u64)
                == Some(true)
            && ledger_safe
            && unique_owner
            && allocated
            && leaf.is_some()
            && user_leaf_read_only_matches(leaf_entry, physical_frame, unsafe {
                addr_of!(NX_ENABLED).read()
            })
            && actual_word == expected_word
            && unsafe { addr_of!(OBSERVED_MMAP_PROTECTION_PROTECT_OK).read() }
            && unsafe { addr_of!(OBSERVED_MMAP_PROTECTION_INVALID_REJECTED).read() }
            && unsafe { addr_of!(OBSERVED_MMAP_PROTECTION_REPEAT_DENIED).read() }
            && unsafe { addr_of!(OBSERVED_MMAP_PROTECTION_LAZY_MAP).read() } == lazy;
        if !valid {
            let directory_frame = if runtime.owned_frames.count > 2
                && runtime.owned_frames.count <= MAX_TASK_OWNED_FRAMES
            {
                runtime.owned_frames.addresses[2]
            } else {
                0
            };
            let directory_valid = directory_frame != 0
                && directory_frame & (PAGE_SIZE as u64 - 1) == 0
                && runtime.owned_frames.addresses[..runtime.owned_frames.count]
                    .contains(&directory_frame)
                && frame_allocator_mut().is_allocated_address(directory_frame);
            let code_pde = if directory_valid {
                unsafe { (directory_frame as *const u64).read_volatile() }
            } else {
                0
            };
            let code_table_frame = code_pde & PAGE_TABLE_ADDRESS_MASK;
            let code_table_valid = directory_valid
                && code_pde & 0x7 == 0x7
                && runtime.owned_frames.addresses[..runtime.owned_frames.count]
                    .contains(&code_table_frame)
                && frame_allocator_mut().is_allocated_address(code_table_frame);
            let code_pte = if code_table_valid {
                unsafe { (code_table_frame as *const u64).read_volatile() }
            } else {
                u64::MAX
            };
            serial_write(b"NORTHSTAR_KERNEL_FAIL mmap_protection_fault_invariant task=");
            serial_write_u32(task_id);
            serial_write(b" error=");
            serial_write_hex(frame.error_code);
            serial_write(b" cr2=");
            serial_write_hex(address);
            serial_write(b" rip=");
            serial_write_hex(frame.rip);
            serial_write(b" expected_rip=");
            serial_write_hex(expected_rip);
            serial_write(b" pte=");
            serial_write_hex(leaf_entry);
            serial_write(b" frame=");
            serial_write_hex(physical_frame);
            serial_write(b" data=");
            serial_write_hex(actual_word);
            serial_write(b" code_table=");
            serial_write_hex(code_table_frame);
            serial_write(b" code_pde=");
            serial_write_hex(code_pde);
            serial_write(b" code_pte=");
            serial_write_hex(code_pte);
            serial_write(b"\r\n");
            exit_qemu(0x11);
        }
        unsafe { addr_of_mut!(OBSERVED_MMAP_PROTECTION_FAULT_VERIFIED).write(true) };
        serial_write(b"NORTHSTAR_MMAP_PROTECTION_FAULT_VERIFIED task=2 vector=14 error=0x0000000000000007 cr2=");
        serial_write_hex(address);
        serial_write(b" rip=");
        serial_write_hex(frame.rip);
        serial_write(b" frame=");
        serial_write_hex(physical_frame);
        serial_write(b" pte=");
        serial_write_hex(leaf_entry);
        serial_write(if lazy {
            b" scenario=lazy content_zero=1 ro_nx=1 frame_owned=1\r\n"
        } else {
            b" scenario=committed content_preserved=1 ro_nx=1 frame_owned=1\r\n"
        });
    }
    #[cfg(northstar_fat16_user_abi_test)]
    let fs_fault_cleanup_count = clear_runtime_file_descriptors(&mut runtime, b"fault");
    #[cfg(all(northstar_fat16_boot, not(northstar_fat16_user_abi_test)))]
    let _ = clear_runtime_file_descriptors(&mut runtime, b"fault");
    runtime.fault_record = Some(UserFaultRecord {
        vector: frame.vector,
        error_code: frame.error_code,
        fault_address: address,
        instruction_pointer: frame.rip,
    });
    unsafe {
        addr_of_mut!(RUNTIME_TASKS)
            .cast::<RuntimeTask>()
            .add(index)
            .write(runtime);
    }
    #[cfg(northstar_fat16_user_abi_test)]
    if task_id == 2 {
        let runtime_after_fault = runtime_task(index);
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
            0 => 8,
            3 => 16,
            6 => 1,
            13 => 2,
            14 => 4,
            17 => 32,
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
        serial_write(b" rip=");
        serial_write_hex(frame.rip);
        serial_write(b" rsp=");
        serial_write_hex(frame.rsp);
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
    serial_write(b" disposition=contained rip=");
    serial_write_hex(frame.rip);
    serial_write(b"\r\n");
    let fault_code = ((frame.vector as i32) << 16) | (frame.error_code as i32 & 0xffff);
    let result = {
        let kernel = unsafe { kernel_mut() };
        dispatch_from_trap(kernel, task_id, Syscall::FaultSelf { fault_code })
    };
    if !matches!(result, Ok(KernelReply::TaskFaulted(_))) {
        serial_write(b"NORTHSTAR_KERNEL_FAIL could_not_contain_user_fault\r\n");
        exit_qemu(0x11);
    }
    #[cfg(northstar_fat16_boot)]
    os_network::tcp_socket_cleanup(task_id);
    #[cfg(northstar_fat16_boot)]
    os_network::udp_socket_cleanup(task_id);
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
    let fault_address = if vector == IDT_PAGE_FAULT_VECTOR {
        let address: u64;
        unsafe { asm!("mov {}, cr2", out(reg) address, options(nomem, nostack, preserves_flags)) };
        address
    } else {
        0
    };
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
    #[cfg(northstar_kernel_double_fault_test)]
    if cs & 3 == 0 && vector == IDT_DOUBLE_FAULT_VECTOR {
        let stack_start = unsafe { addr_of!(DOUBLE_FAULT_STACK.0) as u64 };
        let stack_end = stack_start + PAGE_SIZE as u64;
        let frame_start = frame_ptr as u64;
        let frame_end = frame_start.checked_add(size_of::<TrapFrame>() as u64);
        if error_code != 0
            || frame_start < stack_start
            || frame_end.map_or(true, |end| end > stack_end)
        {
            serial_write(b"NORTHSTAR_DOUBLE_FAULT_IST_FAIL vector=8 frame_on_ist=0 error=");
            serial_write_hex(error_code);
            serial_write(b" frame=");
            serial_write_hex(frame_start);
            serial_write(b" stack_start=");
            serial_write_hex(stack_start);
            serial_write(b" stack_end=");
            serial_write_hex(stack_end);
            serial_write(b"\r\n");
            exit_qemu(0x11);
        }
        serial_write(
            b"NORTHSTAR_DOUBLE_FAULT_IST_OK vector=8 error=0 frame_on_ist=1 bytes=4096\r\n",
        );
        exit_qemu(0x10);
    }
    // APIC spurious interrupts are not in-service and must not receive EOI.
    // The interrupted context may be either CPL0 or CPL3.
    if vector == IDT_APIC_SPURIOUS_VECTOR {
        return frame_ptr;
    }
    #[cfg(northstar_pci_msi_test)]
    if vector == 0x60 && cs & 3 == 0 {
        pci_msi_test::handle_interrupt();
        return frame_ptr;
    }
    #[cfg(all(
        northstar_serial_shell,
        not(northstar_serial_console),
        not(northstar_e1000_test)
    ))]
    if vector == IDT_XHCI_MSI_VECTOR {
        let mut bytes = [0u8; 8];
        let count = xhci::handle_interrupt(&mut bytes);
        if count != 0 {
            let queue = unsafe { &mut *addr_of_mut!(KEYBOARD_QUEUE) };
            for byte in &bytes[..count] {
                queue.push(*byte);
            }
            unsafe { addr_of_mut!(KEYBOARD_INPUT_SOURCE).write(KEYBOARD_SOURCE_XHCI_MSI) };
        }
        lapic_write(LAPIC_EOI_OFFSET, 0);
        unsafe {
            let eois = addr_of!(XHCI_MSI_EOI_COUNT).read().saturating_add(1);
            addr_of_mut!(XHCI_MSI_EOI_COUNT).write(eois);
        }
        return frame_ptr;
    }
    if (IDT_PIC_IRQ_VECTOR_START..=IDT_PIC_IRQ_VECTOR_END).contains(&vector) {
        return handle_pic_irq_interrupt(frame_ptr, vector);
    }
    #[cfg(all(northstar_serial_shell, not(northstar_serial_console)))]
    if vector == IDT_KEYBOARD_VECTOR && cs & 3 == 0 {
        handle_keyboard_interrupt();
        return frame_ptr;
    }
    if cs & 3 == 0 && vector == IDT_TIMER_VECTOR {
        return handle_timer_interrupt(frame_ptr);
    }
    #[cfg(northstar_kernel_wx_test)]
    if cs & 3 == 0 && vector == IDT_PAGE_FAULT_VECTOR {
        let expected_kind = unsafe { addr_of!(KERNEL_WX_EXPECTED_KIND).read() };
        if expected_kind != 0 {
            let address = fault_address;
            let rip = unsafe { addr_of!((*frame_ptr).rip).read() };
            let expected_address = unsafe { addr_of!(KERNEL_WX_EXPECTED_ADDRESS).read() };
            let expected_rip = unsafe { addr_of!(KERNEL_WX_EXPECTED_RIP).read() };
            let resume = unsafe { addr_of!(KERNEL_WX_EXPECTED_RESUME).read() };
            if error_code != 0x3
                || address != expected_address
                || rip != expected_rip
                || resume == 0
            {
                serial_write(
                    b"NORTHSTAR_KERNEL_FAIL wx_probe_fault_mismatch cpl=0 vector=14 error=",
                );
                serial_write_hex(error_code);
                serial_write(b" cr2=");
                serial_write_hex(address);
                serial_write(b" rip=");
                serial_write_hex(rip);
                serial_write(b"\r\n");
                exit_qemu(0x11);
            }
            unsafe {
                addr_of_mut!((*frame_ptr).rip).write(resume);
                let mask = addr_of!(KERNEL_WX_FAULT_MASK).read();
                addr_of_mut!(KERNEL_WX_FAULT_MASK).write(mask | expected_kind);
                addr_of_mut!(KERNEL_WX_EXPECTED_KIND).write(0);
            }
            return frame_ptr;
        }
    }
    #[cfg(northstar_kernel_smep_test)]
    if cs & 3 == 0 && vector == IDT_PAGE_FAULT_VECTOR {
        let expected_address = unsafe { addr_of!(KERNEL_SMEP_EXPECTED_ADDRESS).read() };
        if expected_address != 0 {
            let address = fault_address;
            let rip = unsafe { addr_of!((*frame_ptr).rip).read() };
            let expected_rip = unsafe { addr_of!(KERNEL_SMEP_EXPECTED_RIP).read() };
            let resume = unsafe { addr_of!(KERNEL_SMEP_EXPECTED_RESUME).read() };
            if error_code != 0x11
                || address != expected_address
                || rip != expected_rip
                || resume == 0
            {
                serial_write(
                    b"NORTHSTAR_KERNEL_FAIL smep_probe_fault_mismatch cpl=0 vector=14 error=",
                );
                serial_write_hex(error_code);
                serial_write(b" cr2=");
                serial_write_hex(address);
                serial_write(b" rip=");
                serial_write_hex(rip);
                serial_write(b"\r\n");
                exit_qemu(0x11);
            }
            unsafe {
                addr_of_mut!((*frame_ptr).rip).write(resume);
                addr_of_mut!(KERNEL_SMEP_FAULT_OBSERVED).write(true);
                addr_of_mut!(KERNEL_SMEP_EXPECTED_ADDRESS).write(0);
            }
            return frame_ptr;
        }
    }
    #[cfg(northstar_kernel_smap_test)]
    if cs & 3 == 0 && vector == IDT_PAGE_FAULT_VECTOR {
        let expected_kind = unsafe { addr_of!(KERNEL_SMAP_EXPECTED_KIND).read() };
        if expected_kind != 0 {
            let address = fault_address;
            let rip = unsafe { addr_of!((*frame_ptr).rip).read() };
            let expected_address = unsafe { addr_of!(KERNEL_SMAP_EXPECTED_ADDRESS).read() };
            let expected_rip = unsafe { addr_of!(KERNEL_SMAP_EXPECTED_RIP).read() };
            let expected_error = unsafe { addr_of!(KERNEL_SMAP_EXPECTED_ERROR).read() };
            let resume = unsafe { addr_of!(KERNEL_SMAP_EXPECTED_RESUME).read() };
            if error_code != expected_error
                || address != expected_address
                || rip != expected_rip
                || resume == 0
                || smap_current_ac_set()
            {
                serial_write(
                    b"NORTHSTAR_KERNEL_FAIL smap_probe_fault_mismatch cpl=0 vector=14 error=",
                );
                serial_write_hex(error_code);
                serial_write(b" cr2=");
                serial_write_hex(address);
                serial_write(b" rip=");
                serial_write_hex(rip);
                serial_write(b" ac=");
                serial_write_byte(if smap_current_ac_set() { b'1' } else { b'0' });
                serial_write(b"\r\n");
                exit_qemu(0x11);
            }
            unsafe {
                addr_of_mut!((*frame_ptr).rip).write(resume);
                let mask = addr_of!(KERNEL_SMAP_FAULT_MASK).read();
                addr_of_mut!(KERNEL_SMAP_FAULT_MASK).write(mask | expected_kind);
                addr_of_mut!(KERNEL_SMAP_EXPECTED_KIND).write(0);
                addr_of_mut!(KERNEL_SMAP_EXPECTED_ADDRESS).write(0);
            }
            return frame_ptr;
        }
    }
    if cs & 3 == 0 && vector == IDT_PAGE_FAULT_VECTOR {
        let rip = unsafe { addr_of!((*frame_ptr).rip).read() };
        let rsi = unsafe { addr_of!((*frame_ptr).rsi).read() };
        let rdi = unsafe { addr_of!((*frame_ptr).rdi).read() };
        if let Some(fixup) =
            usercopy_fault_fixup_target(vector, cs, error_code, fault_address, rip, rsi, rdi)
        {
            let saved_rflags = unsafe { addr_of!((*frame_ptr).rflags).read() };
            unsafe {
                addr_of_mut!((*frame_ptr).rip).write(fixup);
                addr_of_mut!((*frame_ptr).rflags).write(saved_rflags & !(1 << 18));
            }
            #[cfg(northstar_kernel_smap_test)]
            unsafe {
                let fault_mask = addr_of!(KERNEL_USERCOPY_FAULT_MASK).read();
                let access_bit = if error_code & 0x2 == 0 { 0x1 } else { 0x2 };
                addr_of_mut!(KERNEL_USERCOPY_FAULT_MASK).write(fault_mask | access_bit);
                addr_of_mut!(KERNEL_USERCOPY_LAST_ADDRESS).write(fault_address);
                addr_of_mut!(KERNEL_USERCOPY_LAST_ERROR).write(error_code);
                addr_of_mut!(KERNEL_USERCOPY_LAST_RIP).write(rip);
                addr_of_mut!(KERNEL_USERCOPY_LAST_SAVED_AC).write(saved_rflags & (1 << 18) != 0);
            }
            return frame_ptr;
        }
    }
    if cs & 3 != 3 {
        serial_write(b"NORTHSTAR_KERNEL_EXCEPTION cpl=");
        serial_write_u32((cs & 3) as u32);
        serial_write(b" vector=");
        serial_write_u32(vector as u32);
        serial_write(b" error=");
        serial_write_hex(error_code);
        if vector == IDT_PAGE_FAULT_VECTOR {
            let cr2: u64;
            unsafe { asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags)) };
            serial_write(b" cr2=");
            serial_write_hex(cr2);
        }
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
        vector if user_exception_is_contained_at_cpl(vector, (cs & 3) as u8) => {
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
    not(any(northstar_timer_preemption_test, northstar_timer_preemption_profile)),
    not(northstar_user_fault_test)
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
    let fault_record = runtime_task(0).fault_record;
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
    let all_children_reaped = [4, 5, 6, 7, 8, 9, 10]
        .into_iter()
        .all(|task_id| kernel.lookup_task_id(task_id).is_none());
    let fault_audit_count = (0..kernel.audit_count())
        .filter_map(|index| kernel.audit_record(index))
        .filter(|record| {
            record.operation == Operation::FaultSelf
                && record
                    .actor_task
                    .is_some_and(|task| matches!(task.get(), 4..=10))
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
                    .is_some_and(|task| matches!(task.get(), 4..=10))
                && record.outcome == Outcome::Success
        })
        .count();
    let all_observed = task_a.is_some_and(|task| task.state == TaskState::Exited)
        && task_b.is_some_and(|task| task.state == TaskState::Exited)
        && root.is_some_and(|task| task.state == TaskState::Running)
        && all_children_reaped
        && fault_audit_count == 7
        && reap_audit_count == 7
        && unsafe { addr_of!(OBSERVED_USER_FAULT_VECTOR_MASK).read() == 63 }
        && unsafe { addr_of!(OBSERVED_USER_FAULT_REAPS).read() == 7 }
        && unsafe { addr_of!(OBSERVED_FAULT_RESOURCES_CLEARED).read() == 7 }
        && unsafe { addr_of!(OBSERVED_FAULT_CHILD_SPAWNS).read() == 7 }
        && unsafe { addr_of!(OBSERVED_FAULT_SIBLING_MASK).read() == 0x3ff }
        && unsafe { addr_of!(OBSERVED_FAULT_CHILD_MAILBOX_PENDING).read() }
        && unsafe { addr_of!(OBSERVED_FAULT_MAILBOX_CLEARED).read() }
        && unsafe { addr_of!(OBSERVED_STACK_GUARD_LAYOUT_VALIDATED).read() }
        && unsafe { addr_of!(OBSERVED_STACK_GUARD_FAULT_REAPED).read() }
        && unsafe { addr_of!(OBSERVED_RING3_MASK).read() == 3 }
        && unsafe { addr_of!(OBSERVED_SWITCHES).read() >= 8 };
    if all_observed {
        serial_write(b"NORTHSTAR_USER_FAULT_ISOLATION_EVIDENCE vectors=6,14,13,14,0,3,17 faulted=7 reaped=7 siblings=2 continued_cpl3=1 root=running mailbox_pending_then_cleared=1 slot_reused=6 stack_guard=present_absent_present alignment_check=am_ac_misaligned_load\r\n");
        serial_write(b"NORTHSTAR_USER_FAULT_ISOLATION_OK idt=real normalized_frames=1 cpl3_containment=1 sibling_survival=1 mailbox_cleanup=1 resource_reap=1 sync_rip_exact=1 stack_guard=present_absent_present alignment_check=verified\r\n");
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_KERNEL_FAIL user_fault_final_invariant_check\r\n");
    exit_qemu(0x11)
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
    let child_ids = [4, 5, 6, 7];
    let all_reaped = child_ids
        .into_iter()
        .all(|raw_id| kernel.lookup_task_id(raw_id).is_none());
    let all_spawn_audits_root_owned = child_ids.into_iter().all(|raw_id| {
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
    let all_waits_blocked_and_completed = child_ids.into_iter().all(|raw_id| {
        audit_contains(
            kernel,
            Operation::WaitChild,
            parent_id.get(),
            Some(raw_id),
            Outcome::Blocked,
        ) && audit_contains(
            kernel,
            Operation::WaitChild,
            parent_id.get(),
            Some(raw_id),
            Outcome::Success,
        )
    });
    let all_reap_audits_root_owned = child_ids.into_iter().all(|raw_id| {
        audit_contains(
            kernel,
            Operation::ReapTask,
            ROOT_TASK_ID.get(),
            Some(raw_id),
            Outcome::Success,
        )
    });
    let normal_child_exits = [4, 5, 7].into_iter().all(|raw_id| {
        audit_contains(
            kernel,
            Operation::ExitSelf,
            raw_id,
            Some(raw_id),
            Outcome::Success,
        )
    });
    let fault_child_faulted =
        audit_contains(kernel, Operation::FaultSelf, 6, Some(6), Outcome::Success);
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
    let runtime_slot_reused = runtimes[2].task_id == ROOT_TASK_ID
        && runtimes[2].cr3 == 0
        && runtimes[2].owned_frames.count == 0
        && !runtimes[2].dynamic_child;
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
        && all_waits_blocked_and_completed
        && all_reap_audits_root_owned
        && normal_child_exits
        && fault_child_faulted
        && raw_create_denied
        && unrelated_wait_denied
        && runtime_slot_reused
        && frames_restored
        && unsafe { addr_of!(OBSERVED_RING3_MASK).read() == 3 }
        && unsafe { addr_of!(OBSERVED_SWITCHES).read() >= 3 };
    if all_observed {
        serial_write(b"NORTHSTAR_PROCESS_SPAWN_EVIDENCE source=fat16_root children=4,5,6,7 principal=OS_ROOT cpl3=1 arg_128=accepted arg_129=rejected elf_invalid=4 resource_limit=1 wait_blocking=4 exit=3 fault=1 reaped=4 frames_restored=1\r\n");
        serial_write(b"NORTHSTAR_PROCESS_SPAWN_OK root_identity_inherited=1 raw_create_kernel_owned=1 direct_parent_wait=1 exit_fault_cleanup=1 runtime_slot_reuse=1 address_spaces_private=1 fd_tables_private=1\r\n");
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
    serial_write_byte(if all_waits_blocked_and_completed {
        b'1'
    } else {
        b'0'
    });
    serial_write(b" reap_audits=");
    serial_write_byte(if all_reap_audits_root_owned {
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
    serial_write_byte(if runtime_slot_reused { b'1' } else { b'0' });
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

#[cfg(northstar_tcp_user_api_test)]
#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished() -> ! {
    let kernel = unsafe { kernel_mut() };
    let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
    let root_task_id = tasks[0].task_id;
    let nonroot_task_id = tasks[1].task_id;
    let root_exited_successfully = kernel.task_record(root_task_id).is_some_and(|task| {
        task.principal_id == ROOT_PRINCIPAL_ID
            && task.state == TaskState::Exited
            && task.exit_code == Some(0)
    });
    let nonroot_exited_successfully = kernel.task_record(nonroot_task_id).is_some_and(|task| {
        task.principal_id != ROOT_PRINCIPAL_ID
            && task.state == TaskState::Exited
            && task.exit_code == Some(0)
    });
    let child_reaped = kernel.lookup_task_id(4).is_none()
        && audit_contains(
            kernel,
            Operation::ReapTask,
            ROOT_TASK_ID.get(),
            Some(4),
            Outcome::Success,
        );
    let sockets_released = os_network::tcp_user_api_slots_free();
    let no_unexpected_user_fault = !unsafe { addr_of!(OBSERVED_USER_FAULT).read() };
    if root_exited_successfully
        && nonroot_exited_successfully
        && child_reaped
        && sockets_released
        && no_unexpected_user_fault
    {
        serial_write(b"NORTHSTAR_TCP_USER_API_KERNEL_OK root_exit=0 nonroot_exit=0 child_reaped=1 socket_slots_released=1 fault_contained=0\r\n");
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_TCP_USER_API_KERNEL_FAIL root_exit=");
    serial_write_byte(if root_exited_successfully { b'1' } else { b'0' });
    serial_write(b" nonroot_exit=");
    serial_write_byte(if nonroot_exited_successfully {
        b'1'
    } else {
        b'0'
    });
    serial_write(b" child_reaped=");
    serial_write_byte(if child_reaped { b'1' } else { b'0' });
    serial_write(b" socket_slots_released=");
    serial_write_byte(if sockets_released { b'1' } else { b'0' });
    serial_write(b" unexpected_fault=");
    serial_write_byte(if no_unexpected_user_fault { b'0' } else { b'1' });
    serial_write(b"\r\n");
    exit_qemu(0x11)
}

#[cfg(northstar_udp_user_api_test)]
#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished() -> ! {
    let kernel = unsafe { kernel_mut() };
    let root_task_id = runtime_task(0).task_id;
    let root_exited_successfully = kernel.task_record(root_task_id).is_some_and(|task| {
        task.principal_id == ROOT_PRINCIPAL_ID
            && task.state == TaskState::Exited
            && task.exit_code == Some(0)
    });
    let sockets_released = os_network::udp_user_api_slots_free();
    let no_unexpected_user_fault = !unsafe { addr_of!(OBSERVED_USER_FAULT).read() };
    if root_exited_successfully && sockets_released && no_unexpected_user_fault {
        serial_write(b"NORTHSTAR_UDP_USER_API_KERNEL_OK root_exit=0 udp_slots_released=1 fault_contained=0\r\n");
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_UDP_USER_API_KERNEL_FAIL root_exit=");
    serial_write_byte(if root_exited_successfully { b'1' } else { b'0' });
    serial_write(b" udp_slots_released=");
    serial_write_byte(if sockets_released { b'1' } else { b'0' });
    serial_write(b" unexpected_fault=");
    serial_write_byte(if no_unexpected_user_fault { b'0' } else { b'1' });
    serial_write(b"\r\n");
    exit_qemu(0x11)
}

#[cfg(northstar_fat32_user_abi_test)]
#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished() -> ! {
    let kernel = unsafe { kernel_mut() };
    let root_task = runtime_task(0).task_id;
    let untrusted_task = runtime_task(1).task_id;
    let root_completed = kernel.task_record(root_task).is_some_and(|task| {
        task.principal_id == ROOT_PRINCIPAL_ID
            && task.state == TaskState::Exited
            && task.exit_code == Some(0)
    });
    let root_record = kernel.task_record(root_task);
    let root_principal = root_record.map_or(u32::MAX, |task| task.principal_id.get());
    let root_state = root_record.map_or(u32::MAX, |task| match task.state {
        TaskState::Ready => 0,
        TaskState::Running => 1,
        TaskState::Blocked => 2,
        TaskState::Exited => 3,
        TaskState::Terminated => 4,
        TaskState::Faulted => 5,
    });
    let root_exit_code = root_record.and_then(|task| task.exit_code).unwrap_or(-1);
    let untrusted_completed = kernel
        .task_record(untrusted_task)
        .is_some_and(|task| task.state == TaskState::Exited && task.exit_code == Some(0));
    let untrusted_exit_code = kernel
        .task_record(untrusted_task)
        .and_then(|task| task.exit_code)
        .unwrap_or(-1);
    let untrusted_record = kernel.task_record(untrusted_task);
    let untrusted_principal = untrusted_record.map_or(u32::MAX, |task| task.principal_id.get());
    let untrusted_state = untrusted_record.map_or(u32::MAX, |task| match task.state {
        TaskState::Ready => 0,
        TaskState::Running => 1,
        TaskState::Blocked => 2,
        TaskState::Exited => 3,
        TaskState::Terminated => 4,
        TaskState::Faulted => 5,
    });
    let no_unexpected_fault = !unsafe { addr_of!(OBSERVED_USER_FAULT).read() };
    if root_completed && untrusted_completed && no_unexpected_fault {
        serial_write(b"NORTHSTAR_FAT32_USER_ABI_KERNEL_OK root_exit=0 untrusted_exit=0 root_authorized=1 untrusted_denied=1 fault=0 virtio_flushes=");
        serial_write_u32(virtio_blk::flush_count());
        serial_write(b" nvme_flushes=");
        serial_write_u32(nvme::flush_count());
        serial_write(b"\r\n");
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_FAT32_USER_ABI_KERNEL_FAIL root_exit=");
    serial_write_byte(if root_completed { b'1' } else { b'0' });
    serial_write(b" untrusted_exit=");
    serial_write_byte(if untrusted_completed { b'1' } else { b'0' });
    serial_write(b" untrusted_code=");
    serial_write_u32(untrusted_exit_code as u32);
    serial_write(b" untrusted_id=");
    serial_write_u32(untrusted_task.get());
    serial_write(b" untrusted_principal=");
    serial_write_u32(untrusted_principal);
    serial_write(b" untrusted_state=");
    serial_write_u32(untrusted_state);
    serial_write(b" root_id=");
    serial_write_u32(root_task.get());
    serial_write(b" root_principal=");
    serial_write_u32(root_principal);
    serial_write(b" root_state=");
    serial_write_u32(root_state);
    serial_write(b" root_code=");
    serial_write_u32(root_exit_code as u32);
    serial_write(b" unexpected_fault=");
    serial_write_byte(if no_unexpected_fault { b'0' } else { b'1' });
    serial_write(b"\r\n");
    exit_qemu(0x11)
}

#[cfg(northstar_anon_reclaim_test)]
#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished() -> ! {
    let kernel = unsafe { kernel_mut() };
    let task_a = runtime_task(0);
    let task_b = runtime_task(1);
    let task_a_exit = kernel.task_record(task_a.task_id);
    let task_b_exit = kernel.task_record(task_b.task_id);
    let states_ok = task_a_exit
        .is_some_and(|task| task.state == TaskState::Exited && task.exit_code == Some(0))
        && task_b_exit
            .is_some_and(|task| task.state == TaskState::Exited && task.exit_code == Some(0));
    let heap_reclaims = unsafe { addr_of!(OBSERVED_ANON_HEAP_RECLAIMS).read() };
    let mmap_reclaims = unsafe { addr_of!(OBSERVED_ANON_MMAP_RECLAIMS).read() };
    let heap_refaults = unsafe { addr_of!(OBSERVED_ANON_HEAP_REFAULTS).read() };
    let mmap_refaults = unsafe { addr_of!(OBSERVED_ANON_MMAP_REFAULTS).read() };
    let free_before = unsafe { addr_of!(OBSERVED_ANON_MMAP_FREE_BEFORE).read() };
    let free_after = unsafe { addr_of!(OBSERVED_ANON_MMAP_FREE_AFTER).read() };
    let heap_reclaims_before = unsafe { addr_of!(OBSERVED_ANON_HEAP_RECLAIMS_BEFORE_MMAP).read() };
    let heap_reclaims_after = heap_reclaims.saturating_sub(heap_reclaims_before);
    let expected_free_after = free_before.checked_add(heap_reclaims_after as usize);
    let heap_frames_observed = unsafe { addr_of!(OBSERVED_ANON_HEAP_BASE_FRAMES).read() };
    let dirty_preserved = unsafe {
        addr_of!(OBSERVED_ANON_HEAP_DIRTY_PRESERVED).read()
            && addr_of!(OBSERVED_ANON_MMAP_DIRTY_PRESERVED).read()
    };
    let isolation = unsafe { addr_of!(OBSERVED_ANON_CR3_ISOLATION).read() }
        && task_a.heap_frames[0] != 0
        && task_b.heap_frames[0] != 0
        && task_a.heap_frames[0] != task_b.heap_frames[0]
        && heap_frames_observed == [task_a.heap_frames[0], task_b.heap_frames[0]]
        && owned_frames_are_disjoint(&task_a.owned_frames, &task_b.owned_frames);
    let mappings_cleaned = task_a.mmap_state.is_empty()
        && task_b.mmap_state.is_empty()
        && task_a.mmap_page_table_frame == 0
        && task_b.mmap_page_table_frame == 0;
    let final_user_checks = unsafe { addr_of!(OBSERVED_ANON_RECLAIM_FINAL_CHECK).read() };
    let no_unexpected_fault = !unsafe { addr_of!(OBSERVED_USER_FAULT).read() };
    let passed = states_ok
        && task_a.heap_break == USER_HEAP_END
        && task_b.heap_break == USER_HEAP_START + PAGE_SIZE as u64
        && heap_reclaims != 0
        && mmap_reclaims != 0
        && heap_refaults != 0
        && mmap_refaults != 0
        && dirty_preserved
        && isolation
        && mappings_cleaned
        && free_before == 0
        && expected_free_after == Some(free_after)
        && unsafe { addr_of!(OBSERVED_ANON_RECLAIM_BASE_FREE).read() != 0 }
        && final_user_checks
        && no_unexpected_fault;
    if passed {
        serial_write(b"NORTHSTAR_ANON_RECLAIM_OK heap_reclaims=");
        serial_write_u32(heap_reclaims as u32);
        serial_write(b" heap_refaults=");
        serial_write_u32(heap_refaults as u32);
        serial_write(b" mmap_reclaims=");
        serial_write_u32(mmap_reclaims as u32);
        serial_write(b" mmap_refaults=");
        serial_write_u32(mmap_refaults as u32);
        serial_write(b" dirty_preserved=1 cr3_private=1 munmap_frames_restored=1\r\n");
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_ANON_RECLAIM_FAIL states=");
    serial_write_byte(if states_ok { b'1' } else { b'0' });
    serial_write(b" heap_reclaims=");
    serial_write_u32(heap_reclaims as u32);
    serial_write(b" heap_refaults=");
    serial_write_u32(heap_refaults as u32);
    serial_write(b" mmap_reclaims=");
    serial_write_u32(mmap_reclaims as u32);
    serial_write(b" mmap_refaults=");
    serial_write_u32(mmap_refaults as u32);
    serial_write(b" free_before=");
    serial_write_u32(free_before as u32);
    serial_write(b" free_after=");
    serial_write_u32(free_after as u32);
    serial_write(b" expected_after=");
    serial_write_u32(expected_free_after.unwrap_or(usize::MAX) as u32);
    serial_write(b" dirty=");
    serial_write_byte(if dirty_preserved { b'1' } else { b'0' });
    serial_write(b" isolation=");
    serial_write_byte(if isolation { b'1' } else { b'0' });
    serial_write(b" mappings_cleaned=");
    serial_write_byte(if mappings_cleaned { b'1' } else { b'0' });
    serial_write(b" final_user_checks=");
    serial_write_byte(if final_user_checks { b'1' } else { b'0' });
    serial_write(b" unexpected_fault=");
    serial_write_byte(if no_unexpected_fault { b'0' } else { b'1' });
    serial_write(b"\r\n");
    exit_qemu(0x11)
}

#[cfg(northstar_mmap_protection_test)]
#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished() -> ! {
    let kernel = unsafe { kernel_mut() };
    let runtimes = unsafe { addr_of!(RUNTIME_TASKS).read() };
    let root_runtime = runtimes[0];
    let sibling_runtime = runtimes[1];
    let root_state = kernel.task_record(root_runtime.task_id);
    let sibling_state = kernel.task_record(sibling_runtime.task_id);
    let lazy = env!("NORTHSTAR_MMAP_PROTECTION_SCENARIO") == "lazy";
    let physical_frame = root_runtime
        .mmap_state
        .physical_for_page(USER_MMAP_BASE)
        .unwrap_or(0);
    let frame_valid = physical_frame != 0
        && physical_frame & (PAGE_SIZE as u64 - 1) == 0
        && root_runtime.owned_frames.count <= MAX_TASK_OWNED_FRAMES
        && root_runtime.owned_frames.addresses[..root_runtime.owned_frames.count]
            .contains(&physical_frame)
        && frame_allocator_mut().is_allocated_address(physical_frame);
    let table_valid = root_runtime.mmap_page_table_frame != 0
        && root_runtime.mmap_page_table_frame & (PAGE_SIZE as u64 - 1) == 0
        && root_runtime.owned_frames.count <= MAX_TASK_OWNED_FRAMES
        && root_runtime.owned_frames.addresses[..root_runtime.owned_frames.count]
            .contains(&root_runtime.mmap_page_table_frame)
        && frame_allocator_mut().is_allocated_address(root_runtime.mmap_page_table_frame);
    let first_entry = if table_valid {
        unsafe { (root_runtime.mmap_page_table_frame as *const u64).read_volatile() }
    } else {
        0
    };
    let second_entry = if table_valid {
        unsafe {
            (root_runtime.mmap_page_table_frame as *const u64)
                .add(1)
                .read_volatile()
        }
    } else {
        u64::MAX
    };
    let word = if frame_valid {
        unsafe { (physical_frame as *const u64).read_volatile() }
    } else {
        u64::MAX
    };
    let expected_word = if lazy { 0 } else { 0x1122_3344_5566_7788 };
    let fault_record_valid = root_runtime.fault_record.is_some_and(|fault| {
        fault.vector == IDT_PAGE_FAULT_VECTOR
            && fault.error_code == 0x7
            && fault.fault_address == USER_MMAP_BASE
            && fault.instruction_pointer
                == unsafe { addr_of!(OBSERVED_MMAP_PROTECTION_EXPECTED_RIP).read() }
    });
    let root_faulted = root_state.is_some_and(|task| task.state == TaskState::Faulted);
    let sibling_exited = sibling_state
        .is_some_and(|task| task.state == TaskState::Exited && task.exit_code == Some(0));
    let fault_audit = audit_contains(
        kernel,
        Operation::FaultSelf,
        root_runtime.task_id.get(),
        Some(root_runtime.task_id.get()),
        Outcome::Success,
    );
    let sibling_exit_audit = audit_contains(
        kernel,
        Operation::ExitSelf,
        sibling_runtime.task_id.get(),
        Some(sibling_runtime.task_id.get()),
        Outcome::Success,
    );
    let pte_valid = table_valid
        && frame_valid
        && user_leaf_read_only_matches(first_entry, physical_frame, unsafe {
            addr_of!(NX_ENABLED).read()
        })
        && second_entry == 0
        && root_runtime
            .mmap_state
            .region_is_read_only(USER_MMAP_BASE, 2 * PAGE_SIZE as u64)
            == Some(true)
        && root_runtime
            .mmap_state
            .mapped_page_count(USER_MMAP_BASE, 2 * PAGE_SIZE as u64)
            == Ok(1)
        && word == expected_word;
    let observations_valid = unsafe {
        addr_of!(OBSERVED_MMAP_PROTECTION_EXPECTED_RIP).read() != 0
            && addr_of!(OBSERVED_MMAP_PROTECTION_PROTECT_OK).read()
            && addr_of!(OBSERVED_MMAP_PROTECTION_INVALID_REJECTED).read()
            && addr_of!(OBSERVED_MMAP_PROTECTION_REPEAT_DENIED).read()
            && addr_of!(OBSERVED_MMAP_PROTECTION_LAZY_MAP).read() == lazy
            && addr_of!(OBSERVED_MMAP_PROTECTION_FAULT_VERIFIED).read()
            && addr_of!(OBSERVED_MMAP_PROTECTION_SIBLING_AFTER_FAULT).read()
            && addr_of!(OBSERVED_USER_FAULT).read()
            && addr_of!(OBSERVED_RING3_MASK).read() == 1
            && addr_of!(OBSERVED_SWITCHES).read() >= 1
    };
    let passed = root_runtime.task_id.get() == 2
        && sibling_runtime.task_id.get() == 3
        && root_faulted
        && sibling_exited
        && fault_record_valid
        && fault_audit
        && sibling_exit_audit
        && pte_valid
        && observations_valid;
    if passed {
        serial_write(if lazy {
            b"NORTHSTAR_MMAP_PROTECTION_OK scenario=lazy syscall=86 exact_region=1 one_way=1 rejected_partial=1 rejected_repeat=1 lazy_ro_nx=1 retry_fault=0x7 cr2_exact=1 rip_exact=1 frame_unchanged_zero=1 pte_frame_user_nx=1 rw_clear=1 tlb_fault=1 containment=1 sibling_after_fault=1\r\n"
        } else {
            b"NORTHSTAR_MMAP_PROTECTION_OK scenario=committed syscall=86 exact_region=1 one_way=1 rejected_partial=1 rejected_repeat=1 prewrite=1 rw_downgrade=1 invlpg=1 retry_fault=0x7 cr2_exact=1 rip_exact=1 frame_unchanged=1 pte_frame_user_nx=1 rw_clear=1 containment=1 sibling_after_fault=1\r\n"
        });
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_MMAP_PROTECTION_FINAL_FAIL root_faulted=");
    serial_write_byte(if root_faulted { b'1' } else { b'0' });
    serial_write(b" sibling_exited=");
    serial_write_byte(if sibling_exited { b'1' } else { b'0' });
    serial_write(b" fault_record=");
    serial_write_byte(if fault_record_valid { b'1' } else { b'0' });
    serial_write(b" audit=");
    serial_write_byte(if fault_audit && sibling_exit_audit {
        b'1'
    } else {
        b'0'
    });
    serial_write(b" pte=");
    serial_write_byte(if pte_valid { b'1' } else { b'0' });
    serial_write(b" observations=");
    serial_write_byte(if observations_valid { b'1' } else { b'0' });
    serial_write(b" first_pte=");
    serial_write_hex(first_entry);
    serial_write(b" second_pte=");
    serial_write_hex(second_entry);
    serial_write(b" frame=");
    serial_write_hex(physical_frame);
    serial_write(b" content=");
    serial_write_hex(word);
    serial_write(b"\r\n");
    exit_qemu(0x11)
}

#[cfg(all(
    not(northstar_mmap_protection_test),
    not(northstar_timer_preemption_test),
    not(northstar_timer_preemption_profile),
    not(northstar_idle_task_test),
    not(northstar_process_lifecycle_test),
    not(northstar_user_fault_test),
    not(northstar_elf_page_permissions_test),
    not(northstar_fat16_process_test),
    not(northstar_tcp_user_api_test),
    not(northstar_udp_user_api_test),
    not(northstar_fat32_user_abi_test),
    not(northstar_anon_reclaim_test)
))]
#[unsafe(no_mangle)]
extern "C" fn kernel_schedule_finished() -> ! {
    let kernel = unsafe { kernel_mut() };
    let tasks = unsafe { addr_of!(RUNTIME_TASKS).read() };
    let task_a = kernel.task_record(tasks[0].task_id);
    let task_b = kernel.task_record(tasks[1].task_id);
    #[cfg(all(not(northstar_brk_test), not(northstar_fat16_user_abi_test)))]
    let denied = audit_contains(
        kernel,
        Operation::TerminateTask,
        tasks[0].task_id.get(),
        Some(tasks[1].task_id.get()),
        Outcome::Denied,
    );
    #[cfg(all(northstar_fat16_user_abi_test, not(northstar_brk_test)))]
    let denied = audit_contains(
        kernel,
        Operation::TerminateTask,
        tasks[1].task_id.get(),
        Some(tasks[0].task_id.get()),
        Outcome::Denied,
    );
    #[cfg(northstar_brk_test)]
    let syscall_policy_valid = !unsafe { addr_of!(OBSERVED_DENIAL).read() };
    #[cfg(not(northstar_brk_test))]
    let syscall_policy_valid = denied && unsafe { addr_of!(OBSERVED_DENIAL).read() };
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
            && counts == [2, 0, 2]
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
            && runtime[0].mmap_state.is_empty()
            && runtime[0].mmap_page_table_frame == 0
            && unsafe { addr_of!(OBSERVED_MMAP_FRAME_COUNTS).read() == [0; MAX_RUNTIME_TASKS] }
            && audit_contains(
                kernel,
                Operation::ReapTask,
                ROOT_TASK_ID.get(),
                Some(4),
                Outcome::Success,
            )
            && unsafe { addr_of!(OBSERVED_BRK_TASK_A_CHECK).read() }
            && unsafe { addr_of!(OBSERVED_BRK_CHILD_CHECK).read() }
            && unsafe { addr_of!(OBSERVED_MMAP_CHILD_UNMAP_CHECK).read() }
            && unsafe { addr_of!(OBSERVED_MMAP_CHILD_EXIT_CLEANUP_CHECK).read() }
            && unsafe { addr_of!(OBSERVED_MMAP_PARENT_CLEANUP_CHECK).read() }
            && unsafe { addr_of!(OBSERVED_MMAP_ROOT_SIBLING_CHECK).read() }
            && unsafe { addr_of!(OBSERVED_MMAP_ROOT_SIBLING_UNMAP_CHECK).read() }
    };
    #[cfg(not(northstar_brk_test))]
    let brk_heap_valid = true;
    #[cfg(northstar_fat16_user_abi_test)]
    let fs_abi_valid = unsafe {
        addr_of!(OBSERVED_FS_USER_READDIR).read()
            && addr_of!(OBSERVED_FS_USER_READ).read()
            && addr_of!(OBSERVED_FS_SEEK).read()
            && addr_of!(OBSERVED_FS_PREAD).read()
            && addr_of!(OBSERVED_FS_PWRITE).read()
            && addr_of!(OBSERVED_FS_APPEND_OPEN).read()
            && (addr_of!(OBSERVED_FS_TRUNCATE).read()
                || addr_of!(OBSERVED_FS_TRUNCATE_COLD_BOOT).read())
            && (addr_of!(OBSERVED_FS_CHMOD).read() || addr_of!(OBSERVED_FS_CHMOD_COLD_BOOT).read())
            && addr_of!(OBSERVED_FS_USER_WRITE_CAPACITY).read()
            && (addr_of!(OBSERVED_FS_MKDIR).read() || addr_of!(OBSERVED_FS_MKDIR_COLD_BOOT).read())
            && (addr_of!(OBSERVED_FS_USER_WRITE).read()
                || addr_of!(OBSERVED_FS_COLD_BOOT_READBACK).read())
            && (!addr_of!(OBSERVED_FS_COLD_BOOT_READBACK).read()
                || addr_of!(OBSERVED_FS_USER_NO_SPACE).read())
            && (!addr_of!(OBSERVED_FS_COLD_BOOT_READBACK).read()
                || addr_of!(OBSERVED_FS_MKDIR_NOSPACE).read())
            && (addr_of!(OBSERVED_FS_USER_UNLINK).read()
                || addr_of!(OBSERVED_FS_COLD_BOOT_READBACK).read())
            && (!addr_of!(OBSERVED_FS_COLD_BOOT_READBACK).read()
                || addr_of!(OBSERVED_FS_USER_UNLINK_NOSPACE).read())
            && (addr_of!(OBSERVED_FS_RMDIR).read() || addr_of!(OBSERVED_FS_RMDIR_COLD_BOOT).read())
            && (!addr_of!(OBSERVED_FS_COLD_BOOT_READBACK).read()
                || addr_of!(OBSERVED_FS_RMDIR_COLD_BOOT).read())
            && (addr_of!(OBSERVED_FS_REMOVE_TREE).read()
                || addr_of!(OBSERVED_FS_COLD_BOOT_READBACK).read())
            && (addr_of!(OBSERVED_FS_RENAME).read()
                || addr_of!(OBSERVED_FS_RENAME_COLD_BOOT).read())
            && addr_of!(OBSERVED_FS_DESCRIPTOR_ISOLATION).read()
            && addr_of!(OBSERVED_FS_NON_ROOT_DENIED).read()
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
        && syscall_policy_valid
        && faulted
        && exited
        && yielded_a
        && yielded_b
        && ipc_sent
        && ipc_received
        && ipc_blocked
        && ring3_mask == 3
        && switches >= 3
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
        #[cfg(not(northstar_brk_test))]
        serial_write(b" audit_denied=1 audit_yields=2 audit_ipc=3 ipc_blocking=1 ipc_wakeup=1 fault_contained=1\r\n");
        #[cfg(northstar_brk_test)]
        serial_write(b" audit_denied=0 audit_yields=2 audit_ipc=3 ipc_blocking=1 ipc_wakeup=1 fault_contained=1\r\n");
        #[cfg(not(northstar_brk_test))]
        serial_write(b"NORTHSTAR_CPL3_SCHEDULER_OK root_principal=1 root_task=1 syscall_policy=restricted page_isolation=1 ipc_siblings=1 ipc_blocking=1\r\n");
        #[cfg(northstar_brk_test)]
        serial_write(b"NORTHSTAR_CPL3_SCHEDULER_OK root_principal=1 root_task=1 syscall_policy=root_privileged page_isolation=1 ipc_siblings=1 ipc_blocking=1\r\n");
        #[cfg(northstar_demand_paging_test)]
        serial_write(b"NORTHSTAR_DEMAND_ZERO_PAGING_OK heap_pages=16 tasks=2,4 per_cr3=1 zeros=1 writable=1 child_reap=zeroed\r\n");
        #[cfg(northstar_brk_test)]
        serial_write(b"NORTHSTAR_BRK_OK syscall=9 byte_break=1 bounds=checked shrink=zero_reclaim=1 per_task=1 child_reap=zeroed out_of_range=contained\r\n");
        #[cfg(northstar_fat16_user_abi_test)]
        serial_write(b"NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_seek_stat_pread_pwrite_readdir44_readdir79_create_mkdir_mkdir_p_write_append_open_truncate_chmod_rename_unlink_rmdir_remove_tree_close root_only=1 path_stat=1 nested_write=1 append_at_eof=1 truncate=1 chmod=1 mkdir=1 mkdir_p=1 rename=1 cross_directory_file_move=1 unlink=1 rmdir=1 remove_tree=1 seek_absolute=1 seek_read_only=1 seek_bounds=1 readdir_lfn_bounds=1 pread_offset=1 pread_cursor_preserved=1 pwrite_offset=1 pwrite_cursor_preserved=1 append_after_pwrite=1 copy_tree_denied=1 df_denied=1 generation_handles=1 per_task_fds=4 max_read=4096 max_write=4096 max_file=61440 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1\r\n");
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
        serial_write(b"NORTHSTAR_PROCESS_LIFECYCLE_OK root_managed=1 bounded_runtime_slots=3 per_child_cr3=1 per_child_stacks=1 identity_monotonic=1\r\n");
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
            b"NORTHSTAR_IDLE_SCHEDULER_EVIDENCE all_user_tasks_blocked=1 idle=sti_hlt timer_wakeups=",
        );
        serial_write_u32(kernel.timer_wakeups().min(u32::MAX as u64) as u32);
        serial_write(b" resumed_cpl3=1 ipc_blocking=1 ipc_wakeup=1\r\n");
        serial_write(b"NORTHSTAR_IDLE_TASK_OK\r\n");
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_KERNEL_FAIL idle_final_invariant_check\r\n");
    exit_qemu(0x11)
}

#[cfg(any(northstar_timer_preemption_test, northstar_timer_preemption_profile))]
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
        serial_write_u32(ticks);
        serial_write(b" timer_preemptions=");
        serial_write_u32(preemptions);
        serial_write(b" core_preemptions=");
        serial_write_u32(core_preemptions.min(u32::MAX as u64) as u32);
        #[cfg(northstar_timer_preemption_test)]
        serial_write(b"\r\nNORTHSTAR_TIMER_PREEMPTION_OK\r\n");
        #[cfg(northstar_timer_preemption_profile)]
        serial_write(b"\r\nNORTHSTAR_TIMER_PREEMPTION_PROFILE_OK\r\n");
        exit_qemu(0x10);
    }
    serial_write(b"NORTHSTAR_KERNEL_FAIL timer_final_invariant_check ticks=");
    serial_write_u32(ticks);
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
    let slot_empty = runtime_task(2).task_id == ROOT_TASK_ID;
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
        || runtime_task(2).task_id != ROOT_TASK_ID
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
    ata_pio::enable_interrupts();
    match ata_pio::probe_primary_master() {
        Ok(info) => {
            serial_write(
                b"NORTHSTAR_ATA_DEVICE_READY bus=primary_master protocol=pio_irq irq=14 vector=46 addressing=lba28 sectors=",
            );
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
                if let AtaError::Timeout(phase) = error {
                    serial_write(b" phase=");
                    serial_write(phase.as_str().as_bytes());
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
const ATA_MULTI_TEST_LBA: u32 = 128;

#[cfg(northstar_ata_pio_test)]
const ATA_MULTI_TEST_SECTORS: usize = 4;

#[cfg(northstar_ata_pio_test)]
const ATA_MULTI_TEST_BYTES: usize = ATA_MULTI_TEST_SECTORS * 512;

#[cfg(northstar_ata_pio_test)]
fn ata_test_pattern() -> [u8; 512] {
    core::array::from_fn(|index| {
        (index as u8).wrapping_mul(37).wrapping_add(0x5a) ^ (index >> 1) as u8
    })
}

#[cfg(northstar_ata_pio_test)]
fn ata_multi_test_pattern() -> [u8; ATA_MULTI_TEST_BYTES] {
    core::array::from_fn(|index| {
        (index as u8)
            .wrapping_mul(53)
            .wrapping_add(((index / 512) as u8).wrapping_mul(71))
            ^ (index >> 2) as u8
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
            let stats = ata_pio::irq_stats();
            serial_write(b"NORTHSTAR_ATA_TEST_FAIL probe=");
            serial_write(error.as_str().as_bytes());
            serial_write(b" irq_entries=");
            serial_write_u32(stats.entries);
            serial_write(b" waits=");
            serial_write_u32(stats.waits);
            serial_write(b" success=");
            serial_write_u32(stats.wait_successes);
            serial_write(b" errors=");
            serial_write_u32(stats.error_returns);
            serial_write(b" timeouts=");
            serial_write_u32(stats.timeouts);
            serial_write(b"\r\n");
            exit_qemu(0x11);
        }
    }
}

#[cfg(northstar_ata_pio_test)]
fn ata_test_irq_evidence(
    expected_waits: u32,
    expected_successes: u32,
    expected_errors: u32,
    minimum_entries: u32,
) {
    let stats = ata_pio::irq_stats();
    if stats.waits != expected_waits
        || stats.wait_successes != expected_successes
        || stats.error_returns != expected_errors
        || stats.timeouts != 0
        || stats.entries < minimum_entries
        || (expected_waits == 0 && stats.entries != 0)
    {
        ata_test_fail(b"irq_completion_counters");
    }
    serial_write(b"NORTHSTAR_ATA_IRQ_EVIDENCE irq=14 vector=46 entries=");
    serial_write_u32(stats.entries);
    serial_write(b" waits=");
    serial_write_u32(stats.waits);
    serial_write(b" success=");
    serial_write_u32(stats.wait_successes);
    serial_write(b" errors=");
    serial_write_u32(stats.error_returns);
    serial_write(b" timeouts=");
    serial_write_u32(stats.timeouts);
    serial_write(b"\r\n");
}

#[cfg(northstar_ata_pio_test)]
fn ata_test_range_rejection(info: DeviceInfo) {
    let irq_entries_before = ata_pio::irq_stats().entries;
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
    let mut multi_buffer = [0xa5; 2 * 512];
    match ata_pio::read_sectors(info.sector_count - 1, &mut multi_buffer) {
        Err(AtaError::OutOfRange { .. }) => {}
        _ => ata_test_fail(b"multi_capacity_range_not_rejected"),
    }
    match ata_pio::read_sectors((1 << 28) - 1, &mut multi_buffer) {
        Err(AtaError::Lba28Range) => {}
        _ => ata_test_fail(b"multi_lba28_crossing_not_rejected"),
    }
    match ata_pio::read_sectors(0, &mut []) {
        Err(AtaError::InvalidTransferLength) => {}
        _ => ata_test_fail(b"empty_multi_transfer_not_rejected"),
    }
    match ata_pio::read_sectors(0, &mut multi_buffer[..511]) {
        Err(AtaError::InvalidTransferLength) => {}
        _ => ata_test_fail(b"unaligned_multi_transfer_not_rejected"),
    }
    if multi_buffer != [0xa5; 2 * 512] {
        ata_test_fail(b"rejected_multi_read_modified_buffer");
    }
    if ata_pio::irq_stats().entries != irq_entries_before {
        ata_test_fail(b"rejected_range_issued_device_irq");
    }
    serial_write(b"NORTHSTAR_ATA_RANGE_REJECTION_OK capacity=1past=reject lba28=0x10000000:reject io_issued=0\r\n");
    serial_write(
        b"NORTHSTAR_ATA_MULTI_RANGE_REJECTION_OK capacity=2past=reject lba28_cross=reject empty=reject unaligned=reject io_issued=0\r\n",
    );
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
                let stats = ata_pio::irq_stats();
                serial_write(b"NORTHSTAR_ATA_TEST_FAIL write=");
                serial_write(error.as_str().as_bytes());
                if let AtaError::Timeout(phase) = error {
                    serial_write(b" phase=");
                    serial_write(phase.as_str().as_bytes());
                }
                serial_write(b" irq_entries=");
                serial_write_u32(stats.entries);
                serial_write(b" waits=");
                serial_write_u32(stats.waits);
                serial_write(b" success=");
                serial_write_u32(stats.wait_successes);
                serial_write(b" errors=");
                serial_write_u32(stats.error_returns);
                serial_write(b" timeouts=");
                serial_write_u32(stats.timeouts);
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
            ata_test_irq_evidence(4, 4, 0, 4);
            serial_write(b"NORTHSTAR_ATA_WRITE_READ_OK lba=42 sectors=");
            serial_write_u32(info.sector_count);
            serial_write(b" protocol=pio_irq irq=14 words=256 flush_cache_irq=1 verified=1\r\n");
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
            ata_test_irq_evidence(2, 2, 0, 2);
            serial_write(b"NORTHSTAR_ATA_PERSISTENCE_OK phase=cold_restart lba=42 read_only=1 data_match=1\r\n");
            serial_write(b"NORTHSTAR_ATA_PIO_TEST_OK phase=verify\r\n");
            exit_qemu(0x10)
        }
        "multi_write" => {
            let info = ata_test_device(probe);
            if info.sector_count < ATA_MULTI_TEST_LBA + ATA_MULTI_TEST_SECTORS as u32 {
                ata_test_fail(b"multi_test_range_outside_disk");
            }
            ata_test_range_rejection(info);
            let expected = ata_multi_test_pattern();
            if let Err(error) = ata_pio::write_sectors(ATA_MULTI_TEST_LBA, &expected) {
                serial_write(b"NORTHSTAR_ATA_TEST_FAIL multi_write=");
                serial_write(error.as_str().as_bytes());
                serial_write(b"\r\n");
                exit_qemu(0x11);
            }
            let mut actual = [0u8; ATA_MULTI_TEST_BYTES];
            if let Err(error) = ata_pio::read_sectors(ATA_MULTI_TEST_LBA, &mut actual) {
                serial_write(b"NORTHSTAR_ATA_TEST_FAIL multi_read_after_write=");
                serial_write(error.as_str().as_bytes());
                serial_write(b"\r\n");
                exit_qemu(0x11);
            }
            if actual != expected {
                ata_test_fail(b"multi_read_after_write_mismatch");
            }
            ata_test_irq_evidence(10, 10, 0, 10);
            serial_write(b"NORTHSTAR_ATA_MULTI_WRITE_READ_OK lba=128 count=4 bytes=2048 protocol=pio_irq per_sector_irq=1 flush_cache_irq=1 verified=1\r\n");
            serial_write(b"NORTHSTAR_ATA_PIO_TEST_OK phase=multi_write\r\n");
            exit_qemu(0x10)
        }
        "multi_verify" => {
            let info = ata_test_device(probe);
            if info.sector_count < ATA_MULTI_TEST_LBA + ATA_MULTI_TEST_SECTORS as u32 {
                ata_test_fail(b"multi_test_range_outside_disk");
            }
            ata_test_range_rejection(info);
            let mut actual = [0u8; ATA_MULTI_TEST_BYTES];
            if let Err(error) = ata_pio::read_sectors(ATA_MULTI_TEST_LBA, &mut actual) {
                serial_write(b"NORTHSTAR_ATA_TEST_FAIL multi_cold_restart_read=");
                serial_write(error.as_str().as_bytes());
                serial_write(b"\r\n");
                exit_qemu(0x11);
            }
            if actual != ata_multi_test_pattern() {
                ata_test_fail(b"multi_cold_restart_data_mismatch");
            }
            ata_test_irq_evidence(5, 5, 0, 5);
            serial_write(b"NORTHSTAR_ATA_MULTI_PERSISTENCE_OK phase=cold_restart lba=128 count=4 read_only=1 data_match=1\r\n");
            serial_write(b"NORTHSTAR_ATA_PIO_TEST_OK phase=multi_verify\r\n");
            exit_qemu(0x10)
        }
        "no_device" => match probe {
            Err(AtaError::NoDevice) => {
                ata_test_irq_evidence(0, 0, 0, 0);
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
                    ata_test_irq_evidence(2, 1, 1, 2);
                    serial_write(b"NORTHSTAR_ATA_DEVICE_ERROR_OK reason=invalid_command status=");
                    serial_write_hex(status as u64);
                    serial_write(b" error=");
                    serial_write_hex(error as u64);
                    serial_write(b" command_rejected=1\r\n");
                    serial_write(b"NORTHSTAR_ATA_PIO_TEST_OK phase=device_error\r\n");
                    exit_qemu(0x10)
                }
                Err(AtaError::DeviceFault { status }) => {
                    ata_test_irq_evidence(2, 1, 1, 2);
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
        _ => ata_test_fail(b"unknown_test_phase"),
    }
}

#[cfg(northstar_bios_large_kernel_test)]
fn verify_bios_large_kernel_probe() {
    let probe = addr_of!(BIOS_LARGE_KERNEL_PROBE).cast::<u8>();
    let first = unsafe { read_volatile(probe) };
    let last = unsafe { read_volatile(probe.add(15)) };
    if first != 0xa5 || last != 0xa5 {
        serial_write(b"NORTHSTAR_BIOS_LARGE_KERNEL_PROBE_FAIL\r\n");
        exit_qemu(0x11);
    }
    serial_write(b"NORTHSTAR_BIOS_LARGE_KERNEL_PROBE_OK bytes=16 first=0xa5 last=0xa5\r\n");
}

fn report_pci_e1000(functions: usize, result: &Result<Option<e1000::DeviceInfo>, e1000::Error>) {
    serial_write(b"NORTHSTAR_PCI_ENUM_OK mechanism=1 functions=");
    serial_write_u32(functions as u32);
    match result {
        Ok(None) => {
            serial_write(b" e1000=absent\r\n");
            serial_write(b"NORTHSTAR_E1000_ABSENT supported_device=8086:100e\r\n");
        }
        Ok(Some(info)) => {
            serial_write(b" e1000=8086:100e bdf=");
            serial_write_u32(info.pci.bus as u32);
            serial_write_byte(b':');
            serial_write_u32(info.pci.device as u32);
            serial_write_byte(b'.');
            serial_write_u32(info.pci.function as u32);
            serial_write(b"\r\nNORTHSTAR_E1000_READY bar0=");
            serial_write_hex(info.bar0 as u64);
            serial_write(b" bar_bytes=");
            serial_write_u32(info.bar0_size);
            serial_write(b" mac=");
            for (index, byte) in info.mac.into_iter().enumerate() {
                if index != 0 {
                    serial_write_byte(b':');
                }
                serial_write_hex(byte as u64);
            }
            serial_write(if info.link_up {
                b" link=up"
            } else {
                b" link=down"
            });
            serial_write(b" dma=static_bounded_interrupt_rx ring=");
            serial_write_u32(network::E1000_RING_DESCRIPTORS as u32);
            serial_write(b"\r\n");
        }
        Err(error) => {
            serial_write(b" e1000=unavailable\r\nNORTHSTAR_E1000_INIT_ERROR reason=");
            serial_write(e1000::error_name(*error));
            serial_write(b"\r\n");
        }
    }
}

#[unsafe(no_mangle)]
#[allow(unreachable_code)]
extern "C" fn kernel_main() -> ! {
    serial_init();
    #[cfg(northstar_kernel_machine_check_test)]
    {
        let early_cr4: u64;
        unsafe {
            asm!(
                "mov {}, cr4",
                out(reg) early_cr4,
                options(nomem, nostack, preserves_flags)
            )
        };
        if early_cr4 & CR4_MCE != 0 {
            serial_write(b"NORTHSTAR_MACHINE_CHECK_EARLY_CR4_MCE_FAIL cr4=");
            serial_write_hex(early_cr4);
            serial_write(b"\r\n");
            exit_qemu(0x11);
        }
        serial_write(b"NORTHSTAR_MACHINE_CHECK_EARLY_CR4_MCE_OFF\r\n");
    }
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

    let nx_enabled = enable_nx_if_supported();
    unsafe { addr_of_mut!(NX_ENABLED).write(nx_enabled) };
    let Some(split_windows) = install_kernel_identity_permissions(nx_enabled) else {
        serial_write(b"NORTHSTAR_KERNEL_FAIL kernel_identity_permissions_unavailable\r\n");
        exit_qemu(0x11);
    };
    serial_write(b"NORTHSTAR_KERNEL_PAGE_POLICY nx=1 cr0_wp=1 efer_nxe=1 split_2m_windows=");
    serial_write_u32(split_windows as u32);
    serial_write(b" kernel_text=ro-x rodata=ro-nx data_bss=rw-nx boot_stack=rw-nx\r\n");

    initialize_frame_allocator();
    #[cfg(any(
        all(northstar_serial_shell, not(northstar_serial_console)),
        northstar_fat16_boot
    ))]
    match unsafe { xhci::discover_and_initialize(map_pci_mmio) } {
        Ok(Some(info)) => {
            if info.is_mass_storage {
                serial_write(b"NORTHSTAR_XHCI_MSC_READY port=");
                serial_write_u32(info.port as u32);
                serial_write(b" slot=");
                serial_write_u32(info.slot as u32);
                serial_write(b" interface=");
                serial_write_u32(info.interface_number as u32);
                serial_write(b" bulk_in=");
                serial_write_u32(info.bulk_in_endpoint as u32);
                serial_write(b" bulk_out=");
                serial_write_u32(info.bulk_out_endpoint as u32);
                serial_write(b" sectors=");
                serial_write_u32(info.sector_count);
                serial_write(b" lun=0 protocol=bot readonly=1\r\n");
            } else {
                serial_write(b"NORTHSTAR_XHCI_KEYBOARD_READY port=");
                serial_write_u32(info.port as u32);
                serial_write(b" slot=");
                serial_write_u32(info.slot as u32);
                serial_write(b" endpoint=");
                serial_write_u32(info.endpoint as u32);
                serial_write(b" transport=polling interrupts=off dma=static\r\n");
            }
        }
        Ok(None) => {
            serial_write(
                b"NORTHSTAR_XHCI_KEYBOARD_UNAVAILABLE reason=no_controller fallback=ps2\r\n",
            );
        }
        Err(error) => {
            serial_write(b"NORTHSTAR_XHCI_KEYBOARD_UNAVAILABLE reason=");
            serial_write(error.name());
            serial_write(b" fallback=ps2\r\n");
        }
    }
    #[cfg(northstar_pci_msi_test)]
    pci_msi_test::run();
    #[cfg(northstar_kernel_cpu_test)]
    let network_timer_enabled = false;
    #[cfg(northstar_kernel_cpu_test)]
    let e1000_irq_line = None;
    #[cfg(not(northstar_kernel_cpu_test))]
    let (pci_functions, e1000_result) = unsafe { e1000::discover_and_initialize(map_pci_mmio) };
    #[cfg(not(northstar_kernel_cpu_test))]
    let e1000_irq_line = e1000::interrupt_line();
    #[cfg(not(northstar_kernel_cpu_test))]
    report_pci_e1000(pci_functions, &e1000_result);
    #[cfg(not(northstar_kernel_cpu_test))]
    let network_timer_enabled =
        cfg!(northstar_fat16_boot) && matches!(e1000_result.as_ref(), Ok(Some(_)));
    #[cfg(northstar_fat16_boot)]
    os_network::initialize(&e1000_result);
    #[cfg(all(northstar_fat16_boot, not(northstar_e1000_test)))]
    {
        // FAT16's first sector read precedes task/TSS setup; vector 46 and IRQ14
        // must already be live before ATA IDENTIFY is issued.
        unsafe { asm!("cli", options(nomem, nostack)) };
        // Validate the unique FADT once with interrupts disabled. RTC syscalls
        // only consume this cached index and never rescan ACPI at syscall level.
        initialize_rtc_century_register_cache();
        install_idt();
        initialize_pic_pit(false, false, None, true);
    }
    #[cfg(northstar_e1000_test)]
    {
        if let Some(irq_line) = e1000::interrupt_line() {
            install_e1000_test_idt(irq_line);
        }
        initialize_pic_pit(false, false, e1000::interrupt_line(), false);
        if let Ok(Some(info)) = e1000_result {
            if let Err(error) = e1000::enable_interrupts() {
                serial_write(b"NORTHSTAR_E1000_IRQ_ENABLE_FAIL reason=");
                serial_write(e1000::error_name(error));
                serial_write(b"\r\n");
                exit_qemu(0x11);
            }
            serial_write(b"NORTHSTAR_E1000_IRQ_READY line=");
            serial_write_u32(info.irq_line as u32);
            serial_write(b" pin=");
            serial_write_u32(info.irq_pin as u32);
            serial_write(b" route=pic_intx rx=ims\r\n");
            unsafe { asm!("sti", options(nomem, nostack)) };
        }
        e1000_test::run(e1000_result, env!("NORTHSTAR_E1000_TEST_SCENARIO"));
    }
    #[cfg(northstar_udp_user_api_test)]
    if os_network::udp_user_api_handle_guard_test(ROOT_TASK_ID.get()) {
        serial_write(
            b"NORTHSTAR_UDP_USER_API_HANDLE_GUARD_OK cross_owner=1 forged=1 generation=1\r\n",
        );
    } else {
        serial_write(b"NORTHSTAR_UDP_USER_API_HANDLE_GUARD_FAIL\r\n");
        exit_qemu(0x11);
    }
    #[cfg(northstar_high_frame_test)]
    drain_legacy_low_frames();
    #[cfg(northstar_fat32_user_abi_test)]
    prepare_fat32_user_abi_test();
    let mut kernel = unsafe { Kernel::boot_in_place(&mut *addr_of_mut!(KERNEL)) };
    let root_principal = ROOT_PRINCIPAL_ID.get();
    let root_task = kernel.root_task_id();
    #[cfg(any(
        northstar_fat16_process_test,
        northstar_fat16_user_abi_test,
        northstar_fat32_user_abi_test,
        northstar_serial_shell,
        northstar_brk_test
    ))]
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
    #[cfg(not(any(
        northstar_fat16_process_test,
        northstar_fat16_user_abi_test,
        northstar_fat32_user_abi_test,
        northstar_serial_shell,
        northstar_brk_test
    )))]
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
    #[cfg(northstar_brk_test)]
    let task_b = match root_dispatch(
        &mut kernel,
        Syscall::CreateRootTask {
            job_id: 1002,
            run_id: 1,
            session_id: 1,
        },
    ) {
        Ok(KernelReply::TaskCreated(id)) => id,
        _ => {
            serial_write(b"NORTHSTAR_KERNEL_FAIL create_root_task_b\r\n");
            exit_qemu(0x11);
        }
    };
    #[cfg(not(northstar_brk_test))]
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
    #[cfg(any(northstar_fat16_user_abi_test, northstar_fat32_user_abi_test))]
    {
        let abi_parent_is_os_root = kernel.task_record(task_a).is_some_and(|record| {
            record.principal_id == ROOT_PRINCIPAL_ID
                && record.parent_task == Some(root_task)
                && record.class == TaskClass::SystemService
        });
        let abi_worker_is_untrusted = kernel.task_record(task_b).is_some_and(|record| {
            record.principal_id != ROOT_PRINCIPAL_ID
                && record.parent_task == Some(root_task)
                && record.class == TaskClass::UntrustedSkill
        });
        if !abi_parent_is_os_root || !abi_worker_is_untrusted {
            serial_write(b"NORTHSTAR_KERNEL_FAIL fat16_abi_task_principal_setup\r\n");
            exit_qemu(0x11);
        }
        #[cfg(northstar_fat16_user_abi_test)]
        serial_write(
            b"NORTHSTAR_FAT16_ABI_TASK_IDENTITY task=2 principal=OS_ROOT task=3 principal=untrusted\r\n",
        );
        #[cfg(northstar_fat32_user_abi_test)]
        serial_write(
            b"NORTHSTAR_FAT32_USER_ABI_TASK_IDENTITY task=2 principal=OS_ROOT task=3 principal=untrusted\r\n",
        );
    }

    #[cfg(all(northstar_fat16_boot, not(northstar_fat32_user_abi_test)))]
    let elf_bytes = match load_fat16_user_elf() {
        Ok(bytes) => bytes,
        Err(error) => report_fat16_rejection(error),
    };
    #[cfg(any(not(northstar_fat16_boot), northstar_fat32_user_abi_test))]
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
    let image_type: &[u8] = match (elf_bytes[16], elf_bytes[17]) {
        (3, 0) => b"ET_DYN",
        _ => b"ET_EXEC",
    };
    #[cfg(all(northstar_fat16_boot, not(northstar_fat32_user_abi_test)))]
    serial_write(b"NORTHSTAR_ELF_LOAD_OK format=ELF64 type=");
    #[cfg(any(not(northstar_fat16_boot), northstar_fat32_user_abi_test))]
    serial_write(b"NORTHSTAR_ELF_LOAD_OK format=ELF64 type=");
    serial_write(image_type);
    #[cfg(all(northstar_fat16_boot, not(northstar_fat32_user_abi_test)))]
    serial_write(b" source=fat16_root entry=");
    #[cfg(any(not(northstar_fat16_boot), northstar_fat32_user_abi_test))]
    serial_write(b" source=floppy entry=");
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
    #[cfg(northstar_anon_reclaim_test)]
    unsafe {
        addr_of_mut!(OBSERVED_ANON_RECLAIM_BASE_FREE).write(frame_allocator_mut().free_count());
    }
    #[cfg(northstar_kernel_wx_test)]
    if !verify_kernel_wx_task_cr3(runtime_task(0).cr3)
        || !verify_kernel_wx_task_cr3(runtime_task(1).cr3)
    {
        serial_write(b"NORTHSTAR_KERNEL_FAIL kernel_wx_task_cr3_permissions\r\n");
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
    let machine_check = configure_machine_check();
    if machine_check.mce_supported != machine_check.mce_enabled {
        serial_write(b"NORTHSTAR_KERNEL_FAIL machine_check_enable_readback\r\n");
        exit_qemu(0x11);
    }
    serial_write(b"NORTHSTAR_MACHINE_CHECK_STATE mce_cpuid=");
    serial_write_byte(if machine_check.mce_supported {
        b'1'
    } else {
        b'0'
    });
    serial_write(b" mca_cpuid=");
    serial_write_byte(if machine_check.mca_supported {
        b'1'
    } else {
        b'0'
    });
    serial_write(b" cr4_mce=");
    serial_write_byte(if machine_check.mce_enabled {
        b'1'
    } else {
        b'0'
    });
    serial_write(b" banks=");
    serial_write_u32(machine_check.bank_count as u32);
    serial_write(b" global_ctl=");
    serial_write_byte(if machine_check.global_control_supported {
        b'1'
    } else {
        b'0'
    });
    serial_write(b" ist3=18\r\n");
    let (smep_supported, smep_enabled) = configure_smep();
    if smep_supported && !smep_enabled {
        serial_write(b"NORTHSTAR_KERNEL_FAIL smep_enable_readback\r\n");
        exit_qemu(0x11);
    }
    let (smap_supported, smap_enabled) = configure_smap();
    if smap_supported != smap_enabled {
        serial_write(b"NORTHSTAR_KERNEL_FAIL smap_enable_readback\r\n");
        exit_qemu(0x11);
    }
    let cr4: u64;
    unsafe { asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags)) };
    serial_write(b"NORTHSTAR_KERNEL_SMEP_STATE cpuid=");
    serial_write_byte(if smep_supported { b'1' } else { b'0' });
    serial_write(b" enabled=");
    serial_write_byte(if smep_enabled { b'1' } else { b'0' });
    serial_write(b" cr4=");
    serial_write_hex(cr4);
    serial_write(b"\r\n");
    serial_write(b"NORTHSTAR_KERNEL_SMAP_STATE cpuid=");
    serial_write_byte(if smap_supported { b'1' } else { b'0' });
    serial_write(b" enabled=");
    serial_write_byte(if smap_enabled { b'1' } else { b'0' });
    serial_write(b" cr4=");
    serial_write_hex(cr4);
    serial_write(b"\r\n");
    #[cfg(northstar_kernel_smep_test)]
    {
        let task = runtime_task(0);
        if !verify_kernel_smep(
            task.cr3,
            task.owned_frames.addresses[3] as *const u64,
            task.user_entry,
            smep_supported,
            smep_enabled,
        ) {
            serial_write(b"NORTHSTAR_KERNEL_FAIL kernel_smep_enforcement\r\n");
            exit_qemu(0x11);
        }
    }
    #[cfg(northstar_kernel_smap_test)]
    {
        let task = runtime_task(0);
        if !verify_kernel_smap(
            task.cr3,
            task.owned_frames.addresses[3] as *const u64,
            smap_supported,
            smap_enabled,
        ) {
            serial_write(b"NORTHSTAR_KERNEL_FAIL kernel_smap_enforcement\r\n");
            exit_qemu(0x11);
        }
    }
    #[cfg(northstar_kernel_wx_test)]
    if !verify_kernel_wx_boot_permissions() {
        serial_write(b"NORTHSTAR_KERNEL_FAIL kernel_wx_boot_permissions\r\n");
        exit_qemu(0x11);
    }
    #[cfg(northstar_kernel_wx_test)]
    serial_write(b"NORTHSTAR_KERNEL_WX_SHARED_CR3_OK tasks=2,3 text=ro-x rodata=ro-nx data_bss=rw-nx boot_stack=rw-nx\r\n");
    // Keep DHCP lifecycle work moving while every CPL3 task is blocked. Timer IRQs
    // only wake/schedule; the idle loop performs network I/O with IRQs disabled.
    initialize_pic_pit(
        cfg!(northstar_monotonic_time_test)
            || cfg!(northstar_timer_preemption_test)
            || cfg!(northstar_timer_preemption_profile)
            || cfg!(northstar_idle_task_test)
            || network_timer_enabled,
        cfg!(all(northstar_serial_shell, not(northstar_serial_console))),
        e1000_irq_line,
        true,
    );
    #[cfg(all(
        northstar_serial_shell,
        not(northstar_serial_console),
        not(northstar_e1000_test)
    ))]
    if xhci::keyboard_ready() {
        if unsafe { addr_of!(LAPIC_APIC_ACTIVE).read() } {
            let destination_apic_id = (lapic_read(0x020) >> 24) as u8;
            match xhci::enable_msi(IDT_XHCI_MSI_VECTOR as u8, destination_apic_id) {
                Ok(info) => {
                    serial_write(b"NORTHSTAR_XHCI_MSI_READY vector=");
                    serial_write_u32(info.vector as u32);
                    serial_write(b" destination=");
                    serial_write_u32(info.destination_apic_id as u32);
                    serial_write(b" pci_msi=1 mme=");
                    serial_write_u32(info.multiple_message_enable as u32);
                    serial_write(b" address=");
                    serial_write_hex(info.address);
                    serial_write(b" data=");
                    serial_write_u32(info.data as u32);
                    serial_write(b" intx_disable=");
                    serial_write_u32(info.intx_disabled as u32);
                    serial_write(b" msix=off readback=verified transport=interrupt\r\n");
                }
                Err(error) => {
                    serial_write(b"NORTHSTAR_XHCI_INTERRUPT_FALLBACK reason=");
                    serial_write(error.name());
                    serial_write(b" transport=polling\r\n");
                }
            }
        } else {
            serial_write(
                b"NORTHSTAR_XHCI_INTERRUPT_FALLBACK reason=local_apic_unavailable transport=polling\r\n",
            );
        }
    }
    #[cfg(not(northstar_kernel_cpu_test))]
    if let Ok(Some(info)) = e1000_result {
        if let Err(error) = e1000::enable_interrupts() {
            serial_write(b"NORTHSTAR_E1000_IRQ_ENABLE_FAIL reason=");
            serial_write(e1000::error_name(error));
            serial_write(b"\r\n");
            exit_qemu(0x11);
        }
        serial_write(b"NORTHSTAR_E1000_IRQ_READY line=");
        serial_write_u32(info.irq_line as u32);
        serial_write(b" pin=");
        serial_write_u32(info.irq_pin as u32);
        serial_write(b" route=pic_intx rx=ims\r\n");
    }
    #[cfg(northstar_fat16_boot)]
    let _ = os_network::initialize_monotonic_clock();
    #[cfg(northstar_ata_pio_test)]
    run_ata_pio_boot_test(initialize_ata_primary_master());
    #[cfg(northstar_fat32_test)]
    run_fat32_boot_test();
    #[cfg(all(
        not(northstar_ata_pio_test),
        not(northstar_fat16_boot),
        not(northstar_fat32_test)
    ))]
    let _ = initialize_ata_primary_master();
    #[cfg(northstar_kernel_exception_test)]
    match env!("NORTHSTAR_KERNEL_EXCEPTION_VECTOR") {
        "0" => unsafe {
            asm!(
                "xor edx, edx",
                "xor ecx, ecx",
                "div ecx",
                options(nomem, nostack)
            );
        },
        "3" => unsafe {
            asm!("int3", options(nomem, nostack));
        },
        "6" => unsafe {
            asm!("ud2", options(nomem, nostack));
        },
        _ => unreachable!("build.rs validates the kernel exception vector"),
    }
    #[cfg(any(northstar_timer_preemption_test, northstar_timer_preemption_profile))]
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
        not(northstar_timer_preemption_profile),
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
    unsafe {
        addr_of_mut!(CURRENT_TASK_INDEX).write(first_task_index);
        addr_of_mut!(CURRENT_TASK_ID).write(first_task_id.get());
        let first_entry = runtime_task(first_task_index).user_entry;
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
    #[cfg(northstar_kernel_double_fault_test)]
    {
        serial_write(b"NORTHSTAR_DOUBLE_FAULT_IST_TEST_BEGIN trigger=gp_delivery_stack_fault\r\n");
        unsafe { northstar_trigger_double_fault() }
    }
    #[cfg(northstar_kernel_nmi_test)]
    run_nmi_ist_test();
    #[cfg(northstar_kernel_machine_check_test)]
    run_machine_check_ist_test();
    let first_frame = runtime_task(first_task_index).saved_frame;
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
static mut OBSERVED_FAULT_SIBLING_MASK: u16 = 0;
#[cfg(northstar_user_fault_test)]
static mut OBSERVED_FAULT_EXPECTED_RIP: u64 = 0;
#[cfg(northstar_user_fault_test)]
static mut OBSERVED_ALIGNMENT_CHECK_ADDRESS: u64 = 0;
#[cfg(northstar_user_fault_test)]
static mut OBSERVED_FAULT_CHILD_SPAWNS: u32 = 0;
#[cfg(northstar_user_fault_test)]
static mut OBSERVED_FAULT_RESOURCES_CLEARED: u32 = 0;
#[cfg(northstar_user_fault_test)]
static mut OBSERVED_FAULT_CHILD_MAILBOX_PENDING: bool = false;
#[cfg(northstar_user_fault_test)]
static mut OBSERVED_FAULT_MAILBOX_CLEARED: bool = false;
#[cfg(northstar_user_fault_test)]
static mut OBSERVED_STACK_GUARD_LAYOUT_VALIDATED: bool = false;
#[cfg(northstar_user_fault_test)]
static mut OBSERVED_STACK_GUARD_FAULT_REAPED: bool = false;

#[cfg(northstar_user_fault_test)]
fn record_fault_sibling_progress(
    task_id: u32,
    expected_fault_mask: u8,
    progress_bit: u16,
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
