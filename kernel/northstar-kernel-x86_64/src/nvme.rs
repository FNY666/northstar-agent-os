//! Synchronous, single-namespace NVMe PCI driver for Northstar's BIOS kernel.
//!
//! The first implementation intentionally uses one Admin queue and one NVM I/O
//! queue, each with a bounded split ring and at most one outstanding command.
//! Queue and data DMA buffers are static, page-aligned, identity-mapped kernel
//! memory. Bulk data transfers are bounded to one page (eight 512-byte LBAs)
//! per command.
use crate::pci::{self, PciAddress, PciDevice};
use core::arch::asm;
use core::hint::spin_loop;
use core::ptr::{addr_of, addr_of_mut, copy_nonoverlapping, read_volatile, write_volatile};
use core::sync::atomic::{fence, AtomicBool, AtomicU32, Ordering};

const NVME_CLASS_CODE: u32 = 0x010802;
const PCI_COMMAND: u8 = 0x04;
const PCI_BAR0: u8 = 0x10;
const PCI_COMMAND_MEMORY: u16 = 1 << 1;
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
const PCI_COMMAND_INTX_DISABLE: u16 = 1 << 10;
const REG_CAP: usize = 0x00;
const REG_VS: usize = 0x08;
const REG_CC: usize = 0x14;
const REG_CSTS: usize = 0x1c;
const REG_AQA: usize = 0x24;
const REG_ASQ: usize = 0x28;
const REG_ACQ: usize = 0x30;
const REG_DOORBELL_BASE: usize = 0x1000;
const CSTS_READY: u32 = 1;
const CSTS_FATAL: u32 = 1 << 1;
const CC_ENABLE: u32 = 1;
const CC_IOSQES_64_BYTES: u32 = 6 << 16;
const CC_IOCQES_16_BYTES: u32 = 4 << 20;
const ADMIN_IDENTIFY: u8 = 0x06;
const ADMIN_SET_FEATURES: u8 = 0x09;
const ADMIN_CREATE_IO_CQ: u8 = 0x05;
const ADMIN_CREATE_IO_SQ: u8 = 0x01;
const NVM_FLUSH: u8 = 0x00;
const NVM_WRITE: u8 = 0x01;
const NVM_READ: u8 = 0x02;
const FEATURE_NUMBER_OF_QUEUES: u32 = 0x07;
const IDENTIFY_CONTROLLER: u32 = 1;
const IDENTIFY_NAMESPACE: u32 = 0;
const NAMESPACE_ID: u32 = 1;
const SECTOR_BYTES: usize = 512;
const PAGE_BYTES: usize = 4096;
const MAX_TRANSFER_SECTORS: usize = PAGE_BYTES / SECTOR_BYTES;
const QUEUE_DEPTH: usize = 8;
const MAX_CONTROLLER_POLLS: usize = 10_000_000;
const MAX_COMMAND_POLLS: usize = 10_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    UnsupportedPciDevice,
    Config(pci::ConfigError),
    MissingBar,
    UnsupportedBar,
    InvalidBar,
    MmioMapFailed,
    BarTooSmall,
    UnsupportedVersion,
    UnsupportedPageSize,
    DoorbellRangeInvalid,
    DmaAddressOutOfRange,
    ControllerFatal,
    ControllerDisableTimeout,
    ControllerEnableTimeout,
    AdminQueueTooSmall,
    InvalidQueueLayout,
    CommandTimeout,
    CompletionQueueCorrupt,
    CommandFailed { status: u16 },
    IdentifyControllerInvalid,
    NamespaceUnavailable,
    NamespaceFormatUnsupported,
    InvalidCapacity,
    CapacityTooLarge,
    LbaOutOfRange,
    InvalidTransferLength,
    NotInitialized,
}
impl Error {
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::UnsupportedPciDevice => 1,
            Self::Config(_) => 2,
            Self::MissingBar => 3,
            Self::UnsupportedBar => 4,
            Self::InvalidBar => 5,
            Self::MmioMapFailed => 6,
            Self::BarTooSmall => 7,
            Self::UnsupportedVersion => 8,
            Self::UnsupportedPageSize => 9,
            Self::DoorbellRangeInvalid => 10,
            Self::DmaAddressOutOfRange => 11,
            Self::ControllerFatal => 12,
            Self::ControllerDisableTimeout => 13,
            Self::ControllerEnableTimeout => 14,
            Self::AdminQueueTooSmall => 15,
            Self::InvalidQueueLayout => 16,
            Self::CommandTimeout => 17,
            Self::CompletionQueueCorrupt => 18,
            Self::CommandFailed { .. } => 19,
            Self::IdentifyControllerInvalid => 20,
            Self::NamespaceUnavailable => 21,
            Self::NamespaceFormatUnsupported => 22,
            Self::InvalidCapacity => 23,
            Self::CapacityTooLarge => 24,
            Self::LbaOutOfRange => 25,
            Self::InvalidTransferLength => 26,
            Self::NotInitialized => 27,
        }
    }
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedPciDevice => "unsupported_pci_device",
            Self::Config(_) => "pci_config",
            Self::MissingBar => "missing_bar",
            Self::UnsupportedBar => "unsupported_bar",
            Self::InvalidBar => "invalid_bar",
            Self::MmioMapFailed => "mmio_map_failed",
            Self::BarTooSmall => "bar_too_small",
            Self::UnsupportedVersion => "unsupported_version",
            Self::UnsupportedPageSize => "unsupported_page_size",
            Self::DoorbellRangeInvalid => "doorbell_range_invalid",
            Self::DmaAddressOutOfRange => "dma_address_out_of_range",
            Self::ControllerFatal => "controller_fatal",
            Self::ControllerDisableTimeout => "controller_disable_timeout",
            Self::ControllerEnableTimeout => "controller_enable_timeout",
            Self::AdminQueueTooSmall => "admin_queue_too_small",
            Self::InvalidQueueLayout => "invalid_queue_layout",
            Self::CommandTimeout => "command_timeout",
            Self::CompletionQueueCorrupt => "completion_queue_corrupt",
            Self::CommandFailed { .. } => "command_failed",
            Self::IdentifyControllerInvalid => "identify_controller_invalid",
            Self::NamespaceUnavailable => "namespace_unavailable",
            Self::NamespaceFormatUnsupported => "namespace_format_unsupported",
            Self::InvalidCapacity => "invalid_capacity",
            Self::CapacityTooLarge => "capacity_too_large",
            Self::LbaOutOfRange => "lba_out_of_range",
            Self::InvalidTransferLength => "invalid_transfer_length",
            Self::NotInitialized => "not_initialized",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DeviceInfo {
    pub(crate) pci: PciAddress,
    pub(crate) namespace_id: u32,
    pub(crate) sector_count: u32,
}
#[derive(Clone, Copy)]
struct BarInfo {
    base: u64,
    size: u64,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Command {
    dwords: [u32; 16],
}
impl Command {
    const fn empty(opcode: u8) -> Self {
        let mut dwords = [0; 16];
        dwords[0] = opcode as u32;
        Self { dwords }
    }
    fn with_cid(mut self, cid: u16) -> Self {
        self.dwords[0] = (self.dwords[0] & 0xffff) | ((cid as u32) << 16);
        self
    }
    fn set_u64(&mut self, index: usize, value: u64) {
        self.dwords[index] = value as u32;
        self.dwords[index + 1] = (value >> 32) as u32;
    }
}
const EMPTY_COMMAND: Command = Command { dwords: [0; 16] };
#[repr(C)]
#[derive(Clone, Copy)]
struct Completion {
    dwords: [u32; 4],
}
const EMPTY_COMPLETION: Completion = Completion { dwords: [0; 4] };
#[repr(C, align(4096))]
struct SubmissionQueue([Command; QUEUE_DEPTH]);
#[repr(C, align(4096))]
struct CompletionQueue([Completion; QUEUE_DEPTH]);
#[repr(C, align(4096))]
struct IdentifyPage([u8; PAGE_BYTES]);
#[repr(C, align(4096))]
struct SectorPage([u8; PAGE_BYTES]);
static mut ADMIN_SQ: SubmissionQueue = SubmissionQueue([EMPTY_COMMAND; QUEUE_DEPTH]);
static mut ADMIN_CQ: CompletionQueue = CompletionQueue([EMPTY_COMPLETION; QUEUE_DEPTH]);
static mut IO_SQ: SubmissionQueue = SubmissionQueue([EMPTY_COMMAND; QUEUE_DEPTH]);
static mut IO_CQ: CompletionQueue = CompletionQueue([EMPTY_COMPLETION; QUEUE_DEPTH]);
static mut IDENTIFY: IdentifyPage = IdentifyPage([0; PAGE_BYTES]);
static mut SECTOR_DMA: SectorPage = SectorPage([0; PAGE_BYTES]);

#[derive(Clone, Copy)]
struct QueueCursor {
    submission_tail: u16,
    completion_head: u16,
    completion_phase: u16,
}
impl QueueCursor {
    const fn empty() -> Self {
        Self {
            submission_tail: 0,
            completion_head: 0,
            completion_phase: 1,
        }
    }
}
#[derive(Clone, Copy)]
struct Driver {
    pci: PciAddress,
    mmio: u64,
    admin_submission_doorbell: u64,
    admin_completion_doorbell: u64,
    io_submission_doorbell: u64,
    io_completion_doorbell: u64,
    namespace_id: u32,
    sector_count: u32,
    next_command_id: u16,
    admin: QueueCursor,
    io: QueueCursor,
}
const EMPTY_DRIVER: Driver = Driver {
    pci: PciAddress {
        bus: 0,
        device: 0,
        function: 0,
    },
    mmio: 0,
    admin_submission_doorbell: 0,
    admin_completion_doorbell: 0,
    io_submission_doorbell: 0,
    io_completion_doorbell: 0,
    namespace_id: 0,
    sector_count: 0,
    next_command_id: 0,
    admin: QueueCursor::empty(),
    io: QueueCursor::empty(),
};
static mut DRIVER: Driver = EMPTY_DRIVER;
static DRIVER_READY: AtomicBool = AtomicBool::new(false);
static REQUEST_LOCK: AtomicBool = AtomicBool::new(false);
static FLUSH_COUNT: AtomicU32 = AtomicU32::new(0);
struct InterruptGuard {
    restore_interrupts: bool,
}
impl InterruptGuard {
    fn acquire() -> Self {
        let flags: usize;
        unsafe {
            asm!("pushfq", "pop {}", out(reg) flags, options(nomem, preserves_flags));
            asm!("cli", options(nomem, nostack));
        }
        while REQUEST_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spin_loop();
        }
        Self {
            restore_interrupts: flags & (1 << 9) != 0,
        }
    }
}
impl Drop for InterruptGuard {
    fn drop(&mut self) {
        REQUEST_LOCK.store(false, Ordering::Release);
        if self.restore_interrupts {
            unsafe { asm!("sti", options(nomem, nostack)) };
        }
    }
}

pub(crate) fn is_ready() -> bool {
    DRIVER_READY.load(Ordering::Acquire)
}
pub(crate) fn flush_count() -> u32 {
    FLUSH_COUNT.load(Ordering::Relaxed)
}
/// Enumerate PCI functions and initialize the first NVMe base-class device.
///
/// A detected NVMe controller that cannot be initialized returns an error;
/// storage selection must not silently fall back to an unrelated ATA disk.
pub(crate) unsafe fn discover_and_initialize(
    map_mmio: fn(u64, u32) -> bool,
) -> Result<Option<DeviceInfo>, Error> {
    if is_ready() {
        let driver = unsafe { addr_of!(DRIVER).read() };
        return Ok(Some(DeviceInfo {
            pci: driver.pci,
            namespace_id: driver.namespace_id,
            sector_count: driver.sector_count,
        }));
    }
    let mut selected = None;
    pci::enumerate(
        |address, register| unsafe { pci::read_config(address, register).unwrap_or(u32::MAX) },
        |device| {
            if selected.is_none() && is_nvme_controller(device) {
                selected = Some(device);
            }
        },
    );
    match selected {
        Some(device) => unsafe { initialize(device, map_mmio).map(Some) },
        None => Ok(None),
    }
}
fn is_nvme_controller(device: PciDevice) -> bool {
    device.class_code == NVME_CLASS_CODE
}
fn doorbell_stride(dstrd: u8) -> Option<u32> {
    4u32.checked_shl(u32::from(dstrd))
}
fn required_bar_size(stride: u32) -> Option<u64> {
    let last_io_cq = REG_DOORBELL_BASE as u64 + 3u64 * u64::from(stride);
    last_io_cq.checked_add(4)
}
fn dma_range_valid(address: u64, length: usize) -> bool {
    address & (PAGE_BYTES as u64 - 1) == 0
        && address
            .checked_add(length as u64)
            .is_some_and(|end| end <= (1u64 << 32))
}
unsafe fn initialize(
    device: PciDevice,
    map_mmio: fn(u64, u32) -> bool,
) -> Result<DeviceInfo, Error> {
    if !is_nvme_controller(device) {
        return Err(Error::UnsupportedPciDevice);
    }
    let (bar, original_command) = unsafe { probe_bar0(device.address)? };
    if bar.size > u64::from(u32::MAX)
        || bar.base > u64::from(u32::MAX)
        || bar
            .base
            .checked_add(bar.size)
            .is_none_or(|end| end > (1u64 << 32))
        || !map_mmio(bar.base, bar.size as u32)
    {
        restore_command(device.address, original_command);
        return Err(Error::MmioMapFailed);
    }
    let mut cleanup = InitializationCleanup {
        address: device.address,
        original_command,
        mmio: bar.base,
        controller_touched: false,
        armed: true,
    };
    let result = (|| -> Result<DeviceInfo, Error> {
        let enabled_command = original_command
            | PCI_COMMAND_MEMORY
            | PCI_COMMAND_BUS_MASTER
            | PCI_COMMAND_INTX_DISABLE;
        write_command(device.address, enabled_command)?;
        let command_after = read_config(device.address, PCI_COMMAND)? as u16;
        if command_after & (PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER | PCI_COMMAND_INTX_DISABLE)
            != (PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER | PCI_COMMAND_INTX_DISABLE)
        {
            restore_command(device.address, original_command);
            return Err(Error::UnsupportedPciDevice);
        }
        let mmio = bar.base;
        if bar.size < REG_DOORBELL_BASE as u64 + 4 {
            return Err(Error::BarTooSmall);
        }
        let cap = mmio_read64(mmio, REG_CAP);
        let version = mmio_read32(mmio, REG_VS);
        if version >> 16 != 1 {
            return Err(Error::UnsupportedVersion);
        }
        let minimum_page_size = ((cap >> 48) & 0x0f) as u8;
        let maximum_page_size = ((cap >> 52) & 0x0f) as u8;
        if minimum_page_size != 0 || maximum_page_size < minimum_page_size {
            return Err(Error::UnsupportedPageSize);
        }
        let stride =
            doorbell_stride(((cap >> 32) & 0x0f) as u8).ok_or(Error::DoorbellRangeInvalid)?;
        let required_size = required_bar_size(stride).ok_or(Error::DoorbellRangeInvalid)?;
        if required_size > bar.size {
            return Err(Error::DoorbellRangeInvalid);
        }
        let max_queue_entries = ((cap & 0xffff) as usize).saturating_add(1);
        if max_queue_entries < QUEUE_DEPTH {
            return Err(Error::AdminQueueTooSmall);
        }
        let admin_sq_addr = addr_of_mut!(ADMIN_SQ) as u64;
        let admin_cq_addr = addr_of_mut!(ADMIN_CQ) as u64;
        let io_sq_addr = addr_of_mut!(IO_SQ) as u64;
        let io_cq_addr = addr_of_mut!(IO_CQ) as u64;
        let identify_addr = addr_of_mut!(IDENTIFY) as u64;
        let sector_dma_addr = addr_of_mut!(SECTOR_DMA) as u64;
        if !dma_range_valid(admin_sq_addr, core::mem::size_of::<SubmissionQueue>())
            || !dma_range_valid(admin_cq_addr, core::mem::size_of::<CompletionQueue>())
            || !dma_range_valid(io_sq_addr, core::mem::size_of::<SubmissionQueue>())
            || !dma_range_valid(io_cq_addr, core::mem::size_of::<CompletionQueue>())
            || !dma_range_valid(identify_addr, PAGE_BYTES)
            || !dma_range_valid(sector_dma_addr, PAGE_BYTES)
        {
            return Err(Error::DmaAddressOutOfRange);
        }
        unsafe {
            core::ptr::write_bytes(
                addr_of_mut!(ADMIN_SQ).cast::<u8>(),
                0,
                core::mem::size_of::<SubmissionQueue>(),
            )
        };
        unsafe {
            core::ptr::write_bytes(
                addr_of_mut!(ADMIN_CQ).cast::<u8>(),
                0,
                core::mem::size_of::<CompletionQueue>(),
            )
        };
        unsafe {
            core::ptr::write_bytes(
                addr_of_mut!(IO_SQ).cast::<u8>(),
                0,
                core::mem::size_of::<SubmissionQueue>(),
            )
        };
        unsafe {
            core::ptr::write_bytes(
                addr_of_mut!(IO_CQ).cast::<u8>(),
                0,
                core::mem::size_of::<CompletionQueue>(),
            )
        };
        unsafe { core::ptr::write_bytes(addr_of_mut!(IDENTIFY).cast::<u8>(), 0, PAGE_BYTES) };

        let cc = mmio_read32(mmio, REG_CC);
        cleanup.controller_touched = true;
        mmio_write32(mmio, REG_CC, cc & !CC_ENABLE);
        wait_controller_ready(mmio, false).map_err(|error| match error {
            Error::ControllerEnableTimeout => Error::ControllerDisableTimeout,
            other => other,
        })?;
        let queue_size_field = (QUEUE_DEPTH as u32) - 1;
        mmio_write32(
            mmio,
            REG_AQA,
            (queue_size_field & 0x0fff) | ((queue_size_field & 0x0fff) << 16),
        );
        mmio_write64(mmio, REG_ASQ, admin_sq_addr);
        mmio_write64(mmio, REG_ACQ, admin_cq_addr);
        fence(Ordering::SeqCst);
        mmio_write32(
            mmio,
            REG_CC,
            CC_ENABLE | CC_IOSQES_64_BYTES | CC_IOCQES_16_BYTES,
        );
        wait_controller_ready(mmio, true)?;

        let mut driver = Driver {
            pci: device.address,
            mmio,
            admin_submission_doorbell: mmio + REG_DOORBELL_BASE as u64,
            admin_completion_doorbell: mmio + REG_DOORBELL_BASE as u64 + u64::from(stride),
            io_submission_doorbell: mmio + REG_DOORBELL_BASE as u64 + 2 * u64::from(stride),
            io_completion_doorbell: mmio + REG_DOORBELL_BASE as u64 + 3 * u64::from(stride),
            namespace_id: NAMESPACE_ID,
            sector_count: 0,
            next_command_id: 0,
            admin: QueueCursor::empty(),
            io: QueueCursor::empty(),
        };
        let mut identify_controller = Command::empty(ADMIN_IDENTIFY);
        identify_controller.dwords[1] = 0;
        identify_controller.set_u64(6, identify_addr);
        identify_controller.dwords[10] = IDENTIFY_CONTROLLER;
        submit_admin(&mut driver, identify_controller)?;
        let controller_data = unsafe { &*addr_of!(IDENTIFY.0) };
        let sqes = controller_data[512];
        let cqes = controller_data[513];
        let namespace_count =
            read_u32(controller_data, 516).ok_or(Error::IdentifyControllerInvalid)?;
        if sqes & 0x0f > 6 || sqes >> 4 < 6 || cqes & 0x0f > 4 || cqes >> 4 < 4 {
            return Err(Error::IdentifyControllerInvalid);
        }
        if namespace_count < NAMESPACE_ID {
            return Err(Error::NamespaceUnavailable);
        }
        let set_queues = make_set_queue_count_command();
        submit_admin(&mut driver, set_queues)?;

        let mut identify_namespace = Command::empty(ADMIN_IDENTIFY);
        identify_namespace.dwords[1] = NAMESPACE_ID;
        identify_namespace.set_u64(6, identify_addr);
        identify_namespace.dwords[10] = IDENTIFY_NAMESPACE;
        submit_admin(&mut driver, identify_namespace)?;
        let namespace_data = unsafe { &*addr_of!(IDENTIFY.0) };
        let sector_count = parse_namespace_capacity(namespace_data, NAMESPACE_ID)?;
        driver.sector_count = sector_count;

        let io_queue_size = (QUEUE_DEPTH as u32) - 1;
        let mut create_cq = Command::empty(ADMIN_CREATE_IO_CQ);
        create_cq.set_u64(6, io_cq_addr);
        create_cq.dwords[10] = (io_queue_size << 16) | 1;
        create_cq.dwords[11] = 1; // physically contiguous; polling, no interrupt vector
        submit_admin(&mut driver, create_cq)?;
        let mut create_sq = Command::empty(ADMIN_CREATE_IO_SQ);
        create_sq.set_u64(6, io_sq_addr);
        create_sq.dwords[10] = (io_queue_size << 16) | 1;
        create_sq.dwords[11] = 1 | (1 << 16); // physically contiguous, CQ 1
        submit_admin(&mut driver, create_sq)?;

        unsafe { addr_of_mut!(DRIVER).write(driver) };
        DRIVER_READY.store(true, Ordering::Release);
        Ok(DeviceInfo {
            pci: device.address,
            namespace_id: NAMESPACE_ID,
            sector_count,
        })
    })();
    if result.is_ok() {
        cleanup.armed = false;
    }
    result
}

struct InitializationCleanup {
    address: PciAddress,
    original_command: u16,
    mmio: u64,
    controller_touched: bool,
    armed: bool,
}
impl Drop for InitializationCleanup {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if self.controller_touched {
            let cc = mmio_read32(self.mmio, REG_CC);
            mmio_write32(self.mmio, REG_CC, cc & !CC_ENABLE);
            for _ in 0..MAX_CONTROLLER_POLLS {
                if mmio_read32(self.mmio, REG_CSTS) & CSTS_READY == 0 {
                    break;
                }
                spin_loop();
            }
        }
        restore_command(self.address, self.original_command);
    }
}
unsafe fn probe_bar0(address: PciAddress) -> Result<(BarInfo, u16), Error> {
    let command = read_config(address, PCI_COMMAND)? as u16;
    let original_low = read_config(address, PCI_BAR0)?;
    if original_low == 0 || original_low == u32::MAX {
        return Err(Error::MissingBar);
    }
    if original_low & 1 != 0 {
        return Err(Error::UnsupportedBar);
    }
    let kind = (original_low >> 1) & 3;
    if kind == 1 || kind == 3 {
        return Err(Error::UnsupportedBar);
    }
    let is_64 = kind == 2;
    let original_high = if is_64 {
        read_config(address, PCI_BAR0 + 4)?
    } else {
        0
    };
    if is_64 && original_high != 0 {
        return Err(Error::InvalidBar);
    }
    write_command(
        address,
        command & !(PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER),
    )?;
    let probe = (|| {
        write_config(address, PCI_BAR0, u32::MAX)?;
        if is_64 {
            write_config(address, PCI_BAR0 + 4, u32::MAX)?;
        }
        let mask_low = read_config(address, PCI_BAR0)? & 0xffff_fff0;
        let mask_high = if is_64 {
            read_config(address, PCI_BAR0 + 4)?
        } else {
            0
        };
        let base = (u64::from(original_high) << 32) | u64::from(original_low & 0xffff_fff0);
        let mask = if is_64 {
            (u64::from(mask_high) << 32) | u64::from(mask_low)
        } else {
            u64::from(mask_low)
        };
        let size = if is_64 {
            (!mask).wrapping_add(1)
        } else {
            u64::from((!(mask as u32)).wrapping_add(1))
        };
        if mask == 0
            || !size.is_power_of_two()
            || size < 0x1004
            || size > u64::from(u32::MAX)
            || base == 0
            || base & (size - 1) != 0
            || base.checked_add(size).is_none_or(|end| end > (1u64 << 32))
        {
            return Err(Error::InvalidBar);
        }
        Ok(BarInfo { base, size })
    })();
    let restore_low = write_config(address, PCI_BAR0, original_low);
    let restore_high = if is_64 {
        write_config(address, PCI_BAR0 + 4, original_high)
    } else {
        Ok(())
    };
    restore_command(address, command);
    let bar = probe?;
    restore_low?;
    restore_high?;
    Ok((bar, command))
}
fn wait_controller_ready(mmio: u64, ready: bool) -> Result<(), Error> {
    for _ in 0..MAX_CONTROLLER_POLLS {
        let status = mmio_read32(mmio, REG_CSTS);
        if status & CSTS_FATAL != 0 {
            return Err(Error::ControllerFatal);
        }
        if (status & CSTS_READY != 0) == ready {
            return Ok(());
        }
        spin_loop();
    }
    Err(Error::ControllerEnableTimeout)
}
fn submit_admin(driver: &mut Driver, command: Command) -> Result<u32, Error> {
    submit_command(driver, 0, command)
}
fn submit_io(driver: &mut Driver, command: Command) -> Result<u32, Error> {
    submit_command(driver, 1, command)
}
fn submit_command(driver: &mut Driver, queue_id: u16, mut command: Command) -> Result<u32, Error> {
    let (sq, cq, cursor, sq_doorbell, cq_doorbell) = match queue_id {
        0 => (
            unsafe { addr_of_mut!(ADMIN_SQ.0).cast::<Command>() },
            unsafe { addr_of_mut!(ADMIN_CQ.0).cast::<Completion>() },
            &mut driver.admin,
            driver.admin_submission_doorbell,
            driver.admin_completion_doorbell,
        ),
        1 => (
            unsafe { addr_of_mut!(IO_SQ.0).cast::<Command>() },
            unsafe { addr_of_mut!(IO_CQ.0).cast::<Completion>() },
            &mut driver.io,
            driver.io_submission_doorbell,
            driver.io_completion_doorbell,
        ),
        _ => return Err(Error::InvalidQueueLayout),
    };
    let cid = driver.next_command_id;
    driver.next_command_id = driver.next_command_id.wrapping_add(1);
    command = command.with_cid(cid);
    let tail = usize::from(cursor.submission_tail);
    if tail >= QUEUE_DEPTH || usize::from(cursor.completion_head) >= QUEUE_DEPTH {
        return Err(Error::InvalidQueueLayout);
    }
    unsafe { write_volatile(sq.add(tail), command) };
    let next_tail = (tail + 1) % QUEUE_DEPTH;
    cursor.submission_tail = next_tail as u16;
    fence(Ordering::Release);
    unsafe { write_volatile(sq_doorbell as *mut u32, next_tail as u32) };

    for _ in 0..MAX_COMMAND_POLLS {
        let head = usize::from(cursor.completion_head);
        let completion = unsafe { read_volatile(cq.add(head)) };
        let status = (completion.dwords[3] >> 16) as u16;
        if status & 1 == cursor.completion_phase {
            fence(Ordering::Acquire);
            let sq_head = (completion.dwords[2] & 0xffff) as usize;
            let completed_sq = (completion.dwords[2] >> 16) as u16;
            let completed_cid = (completion.dwords[3] & 0xffff) as u16;
            if sq_head >= QUEUE_DEPTH || completed_sq != queue_id || completed_cid != cid {
                return Err(Error::CompletionQueueCorrupt);
            }
            let result = completion.dwords[0];
            cursor.completion_head = ((head + 1) % QUEUE_DEPTH) as u16;
            if cursor.completion_head == 0 {
                cursor.completion_phase ^= 1;
            }
            fence(Ordering::Release);
            unsafe { write_volatile(cq_doorbell as *mut u32, u32::from(cursor.completion_head)) };
            if status & !1 != 0 {
                return Err(Error::CommandFailed { status });
            }
            return Ok(result);
        }
        let controller_status = mmio_read32(driver.mmio, REG_CSTS);
        if controller_status & CSTS_FATAL != 0 {
            return Err(Error::ControllerFatal);
        }
        spin_loop();
    }
    Err(Error::CommandTimeout)
}
fn parse_namespace_capacity(data: &[u8; PAGE_BYTES], namespace_id: u32) -> Result<u32, Error> {
    if namespace_id != NAMESPACE_ID {
        return Err(Error::NamespaceUnavailable);
    }
    let capacity = read_u64(data, 0).ok_or(Error::InvalidCapacity)?;
    let number_of_lba_formats = data[25];
    let active_format = data[26] & 0x0f;
    if data[26] & 0x60 != 0
        || u16::from(active_format) > u16::from(number_of_lba_formats)
        || active_format >= 16
    {
        return Err(Error::NamespaceFormatUnsupported);
    }
    let format_offset = 128usize
        .checked_add(
            usize::from(active_format)
                .checked_mul(4)
                .ok_or(Error::NamespaceFormatUnsupported)?,
        )
        .ok_or(Error::NamespaceFormatUnsupported)?;
    let metadata_size = read_u16(data, format_offset).ok_or(Error::NamespaceFormatUnsupported)?;
    let data_size_exponent = *data
        .get(format_offset + 2)
        .ok_or(Error::NamespaceFormatUnsupported)?;
    if metadata_size != 0 || data_size_exponent != 9 {
        return Err(Error::NamespaceFormatUnsupported);
    }
    if capacity == 0 {
        return Err(Error::InvalidCapacity);
    }
    if capacity > u32::MAX as u64 {
        return Err(Error::CapacityTooLarge);
    }
    Ok(capacity as u32)
}
fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let field = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([field[0], field[1]]))
}
fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let field = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([field[0], field[1], field[2], field[3]]))
}
fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let field = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        field[0], field[1], field[2], field[3], field[4], field[5], field[6], field[7],
    ]))
}
fn sector_count_for_length(length: usize) -> Result<usize, Error> {
    if length % SECTOR_BYTES != 0 {
        return Err(Error::InvalidTransferLength);
    }
    let count = length / SECTOR_BYTES;
    if count > u32::MAX as usize {
        return Err(Error::LbaOutOfRange);
    }
    Ok(count)
}
fn validate_transfer_range(lba: u32, sector_count: usize, capacity: u32) -> Result<(), Error> {
    if sector_count == 0 {
        return Ok(());
    }
    let sector_count = u32::try_from(sector_count).map_err(|_| Error::LbaOutOfRange)?;
    let end = lba.checked_add(sector_count).ok_or(Error::LbaOutOfRange)?;
    if end > capacity {
        return Err(Error::LbaOutOfRange);
    }
    Ok(())
}
fn next_transfer_sector_count(remaining: usize) -> usize {
    remaining.min(MAX_TRANSFER_SECTORS)
}
fn make_transfer_command(
    opcode: u8,
    namespace_id: u32,
    lba: u32,
    sector_count: usize,
    data_address: u64,
) -> Result<Command, Error> {
    if sector_count == 0 || sector_count > MAX_TRANSFER_SECTORS {
        return Err(Error::InvalidTransferLength);
    }
    let mut command = Command::empty(opcode);
    command.dwords[1] = namespace_id;
    command.set_u64(6, data_address);
    command.dwords[10] = lba;
    command.dwords[11] = 0;
    command.dwords[12] = (sector_count - 1) as u32; // NLB is zero-based.
    Ok(command)
}
fn make_set_queue_count_command() -> Command {
    let mut command = Command::empty(ADMIN_SET_FEATURES);
    command.dwords[10] = FEATURE_NUMBER_OF_QUEUES;
    // The fields are zero-based, so a value of zero requests one SQ and one CQ.
    command.dwords[11] = 0;
    command
}
fn with_driver<T>(operation: impl FnOnce(&mut Driver) -> Result<T, Error>) -> Result<T, Error> {
    if !is_ready() {
        return Err(Error::NotInitialized);
    }
    let _guard = InterruptGuard::acquire();
    if !is_ready() {
        return Err(Error::NotInitialized);
    }
    let mut driver = unsafe { addr_of!(DRIVER).read() };
    let result = operation(&mut driver);
    unsafe { addr_of_mut!(DRIVER).write(driver) };
    if matches!(
        result,
        Err(Error::CommandTimeout | Error::CompletionQueueCorrupt | Error::ControllerFatal)
    ) {
        // A timed-out or malformed completion makes queue state uncertain. Stop
        // all later commands instead of reusing descriptors with unknown owner.
        DRIVER_READY.store(false, Ordering::Release);
    }
    result
}
pub(crate) fn read_sector(lba: u32, output: &mut [u8; SECTOR_BYTES]) -> Result<(), Error> {
    with_driver(|driver| {
        if lba >= driver.sector_count {
            return Err(Error::LbaOutOfRange);
        }
        let address = unsafe { addr_of_mut!(SECTOR_DMA.0) as u64 };
        let command = make_transfer_command(NVM_READ, driver.namespace_id, lba, 1, address)?;
        submit_io(driver, command)?;
        unsafe {
            copy_nonoverlapping(
                addr_of!(SECTOR_DMA.0).cast::<u8>(),
                output.as_mut_ptr(),
                SECTOR_BYTES,
            )
        };
        Ok(())
    })
}
pub(crate) fn write_sector(lba: u32, input: &[u8; SECTOR_BYTES]) -> Result<(), Error> {
    with_driver(|driver| {
        if lba >= driver.sector_count {
            return Err(Error::LbaOutOfRange);
        }
        let address = unsafe { addr_of_mut!(SECTOR_DMA.0) as u64 };
        unsafe {
            copy_nonoverlapping(
                input.as_ptr(),
                addr_of_mut!(SECTOR_DMA.0).cast::<u8>(),
                SECTOR_BYTES,
            )
        };
        fence(Ordering::Release);
        let command = make_transfer_command(NVM_WRITE, driver.namespace_id, lba, 1, address)?;
        submit_io(driver, command)?;
        Ok(())
    })
}
pub(crate) fn read_sectors(lba: u32, output: &mut [u8]) -> Result<(), Error> {
    let count = sector_count_for_length(output.len())?;
    if count == 0 {
        return Ok(());
    }
    if lba.checked_add(count as u32).is_none() {
        return Err(Error::LbaOutOfRange);
    }
    with_driver(|driver| {
        validate_transfer_range(lba, count, driver.sector_count)?;
        let dma_buffer = unsafe { addr_of_mut!(SECTOR_DMA.0).cast::<u8>() };
        let dma_address = dma_buffer as u64;
        let mut sectors_done = 0usize;
        while sectors_done < count {
            let chunk_sectors = next_transfer_sector_count(count - sectors_done);
            let chunk_bytes = chunk_sectors * SECTOR_BYTES;
            let byte_start = sectors_done * SECTOR_BYTES;
            let chunk = &mut output[byte_start..byte_start + chunk_bytes];
            let chunk_lba = lba
                .checked_add(sectors_done as u32)
                .ok_or(Error::LbaOutOfRange)?;
            let command = make_transfer_command(
                NVM_READ,
                driver.namespace_id,
                chunk_lba,
                chunk_sectors,
                dma_address,
            )?;
            submit_io(driver, command)?;
            unsafe { copy_nonoverlapping(dma_buffer, chunk.as_mut_ptr(), chunk_bytes) };
            sectors_done += chunk_sectors;
        }
        Ok(())
    })
}
pub(crate) fn write_sectors(lba: u32, input: &[u8]) -> Result<(), Error> {
    let count = sector_count_for_length(input.len())?;
    if count == 0 {
        return Ok(());
    }
    if lba.checked_add(count as u32).is_none() {
        return Err(Error::LbaOutOfRange);
    }
    with_driver(|driver| {
        validate_transfer_range(lba, count, driver.sector_count)?;
        let dma_buffer = unsafe { addr_of_mut!(SECTOR_DMA.0).cast::<u8>() };
        let dma_address = dma_buffer as u64;
        let mut sectors_done = 0usize;
        while sectors_done < count {
            let chunk_sectors = next_transfer_sector_count(count - sectors_done);
            let chunk_bytes = chunk_sectors * SECTOR_BYTES;
            let byte_start = sectors_done * SECTOR_BYTES;
            let chunk = &input[byte_start..byte_start + chunk_bytes];
            let chunk_lba = lba
                .checked_add(sectors_done as u32)
                .ok_or(Error::LbaOutOfRange)?;
            unsafe { copy_nonoverlapping(chunk.as_ptr(), dma_buffer, chunk_bytes) };
            fence(Ordering::Release);
            let command = make_transfer_command(
                NVM_WRITE,
                driver.namespace_id,
                chunk_lba,
                chunk_sectors,
                dma_address,
            )?;
            submit_io(driver, command)?;
            sectors_done += chunk_sectors;
        }
        Ok(())
    })
}
pub(crate) fn flush() -> Result<(), Error> {
    with_driver(|driver| {
        let command = {
            let mut command = Command::empty(NVM_FLUSH);
            command.dwords[1] = driver.namespace_id;
            command
        };
        submit_io(driver, command)?;
        FLUSH_COUNT.fetch_add(1, Ordering::Relaxed);
        Ok(())
    })
}
fn read_config(address: PciAddress, register: u8) -> Result<u32, Error> {
    unsafe { pci::read_config(address, register) }.map_err(Error::Config)
}
fn write_config(address: PciAddress, register: u8, value: u32) -> Result<(), Error> {
    unsafe { pci::write_config(address, register, value) }.map_err(Error::Config)
}
fn write_command(address: PciAddress, command: u16) -> Result<(), Error> {
    write_config(address, PCI_COMMAND, u32::from(command))
}
fn restore_command(address: PciAddress, command: u16) {
    let _ = write_command(address, command);
}
fn mmio_read32(base: u64, offset: usize) -> u32 {
    unsafe { read_volatile((base as *const u8).add(offset).cast::<u32>()) }
}
fn mmio_write32(base: u64, offset: usize, value: u32) {
    unsafe { write_volatile((base as *mut u8).add(offset).cast::<u32>(), value) }
}
fn mmio_read64(base: u64, offset: usize) -> u64 {
    unsafe { read_volatile((base as *const u8).add(offset).cast::<u64>()) }
}
fn mmio_write64(base: u64, offset: usize, value: u64) {
    unsafe { write_volatile((base as *mut u8).add(offset).cast::<u64>(), value) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nvme_discovery_matches_class_not_vendor_id() {
        let controller = PciDevice {
            address: PciAddress {
                bus: 0,
                device: 3,
                function: 0,
            },
            vendor_id: 0x1b36,
            device_id: 0x0010,
            class_code: NVME_CLASS_CODE,
            header_type: 0,
        };
        assert!(is_nvme_controller(controller));
        assert!(!is_nvme_controller(PciDevice {
            class_code: 0x010601,
            ..controller
        }));
        assert!(!is_nvme_controller(PciDevice {
            class_code: 0x01080200,
            ..controller
        }));
    }
    #[test]
    fn doorbell_stride_and_bar_bounds_are_checked() {
        assert_eq!(doorbell_stride(0), Some(4));
        assert_eq!(doorbell_stride(3), Some(32));
        assert_eq!(doorbell_stride(15), Some(0x20000));
        assert_eq!(doorbell_stride(32), None);
        assert_eq!(required_bar_size(4), Some(0x1010));
        assert!(required_bar_size(u32::MAX).is_some());
    }
    #[test]
    fn dma_regions_must_be_page_aligned_and_below_four_gib() {
        assert!(dma_range_valid(0x1000, 0x1000));
        assert!(!dma_range_valid(0x1001, 0x1000));
        assert!(!dma_range_valid((1u64 << 32) - 0x1000, 0x1001));
        assert!(dma_range_valid((1u64 << 32) - 0x1000, 0x1000));
        assert!(!dma_range_valid(u64::MAX - 0xfff, 0x1000));
    }
    #[test]
    fn transfer_length_and_lba_ranges_are_checked_before_submission() {
        assert_eq!(sector_count_for_length(0), Ok(0));
        assert_eq!(sector_count_for_length(SECTOR_BYTES), Ok(1));
        assert_eq!(sector_count_for_length(3 * SECTOR_BYTES), Ok(3));
        assert_eq!(
            sector_count_for_length(SECTOR_BYTES - 1),
            Err(Error::InvalidTransferLength)
        );
        assert_eq!(
            sector_count_for_length(SECTOR_BYTES + 1),
            Err(Error::InvalidTransferLength)
        );
        assert_eq!(
            sector_count_for_length((u32::MAX as usize + 1) * SECTOR_BYTES),
            Err(Error::LbaOutOfRange)
        );

        assert_eq!(validate_transfer_range(u32::MAX, 0, 0), Ok(()));
        assert_eq!(validate_transfer_range(7, 1, 8), Ok(()));
        assert_eq!(validate_transfer_range(0, 8, 8), Ok(()));
        assert_eq!(validate_transfer_range(8, 1, 8), Err(Error::LbaOutOfRange));
        assert_eq!(
            validate_transfer_range(u32::MAX, 1, u32::MAX),
            Err(Error::LbaOutOfRange)
        );
        assert_eq!(
            validate_transfer_range(0, u32::MAX as usize + 1, u32::MAX),
            Err(Error::LbaOutOfRange)
        );
    }
    #[test]
    fn transfer_chunks_never_exceed_the_dma_page() {
        assert_eq!(MAX_TRANSFER_SECTORS, 8);
        for (total, expected) in [
            (0, &[][..]),
            (1, &[1][..]),
            (8, &[8][..]),
            (9, &[8, 1][..]),
            (16, &[8, 8][..]),
        ] {
            let mut remaining = total;
            let mut chunk_index = 0;
            let mut transferred = 0;
            while remaining > 0 {
                let next = next_transfer_sector_count(remaining);
                assert!((1..=MAX_TRANSFER_SECTORS).contains(&next));
                assert_eq!(expected.get(chunk_index), Some(&next));
                chunk_index += 1;
                transferred += next;
                remaining -= next;
            }
            assert_eq!(chunk_index, expected.len());
            assert_eq!(transferred, total);
        }
    }
    #[test]
    fn namespace_requires_active_512_byte_lba_format_and_bounded_capacity() {
        let mut identify = [0u8; PAGE_BYTES];
        identify[0..8].copy_from_slice(&0x1234u64.to_le_bytes());
        identify[25] = 0;
        identify[26] = 0;
        identify[128..130].copy_from_slice(&0u16.to_le_bytes());
        identify[130] = 9;
        assert_eq!(
            parse_namespace_capacity(&identify, NAMESPACE_ID),
            Ok(0x1234)
        );
        identify[130] = 12;
        assert_eq!(
            parse_namespace_capacity(&identify, NAMESPACE_ID),
            Err(Error::NamespaceFormatUnsupported)
        );
        identify[130] = 9;
        assert_eq!(
            parse_namespace_capacity(&identify, 2),
            Err(Error::NamespaceUnavailable)
        );
    }
    #[test]
    fn namespace_rejects_bad_formats_and_capacity_overflow() {
        let mut identify = [0u8; PAGE_BYTES];
        identify[0..8].copy_from_slice(&32u64.to_le_bytes());
        identify[25] = 0;
        identify[26] = 1;
        assert_eq!(
            parse_namespace_capacity(&identify, NAMESPACE_ID),
            Err(Error::NamespaceFormatUnsupported)
        );
        identify[26] = 0;
        identify[128..130].copy_from_slice(&8u16.to_le_bytes());
        identify[130] = 9;
        assert_eq!(
            parse_namespace_capacity(&identify, NAMESPACE_ID),
            Err(Error::NamespaceFormatUnsupported)
        );
        identify[128..130].fill(0);
        identify[0..8].copy_from_slice(&((u32::MAX as u64) + 1).to_le_bytes());
        assert_eq!(
            parse_namespace_capacity(&identify, NAMESPACE_ID),
            Err(Error::CapacityTooLarge)
        );
    }
    #[test]
    fn transfer_command_encodes_zero_based_nlb_and_preserves_command_layout() {
        let address = 0x1234_5678_9abc_0000;
        for (sector_count, expected_nlb) in [(1, 0), (2, 1), (8, 7)] {
            let command =
                make_transfer_command(NVM_READ, NAMESPACE_ID, 0x2345_6789, sector_count, address)
                    .unwrap()
                    .with_cid(0xa55a);
            assert_eq!(command.dwords[0], 0xa55a_0002);
            assert_eq!(command.dwords[1], 1);
            assert_eq!(command.dwords[6], 0x9abc_0000);
            assert_eq!(command.dwords[7], 0x1234_5678);
            assert_eq!(command.dwords[10], 0x2345_6789);
            assert_eq!(command.dwords[11], 0);
            assert_eq!(command.dwords[12], expected_nlb);
        }
        assert!(matches!(
            make_transfer_command(NVM_READ, NAMESPACE_ID, 0, 0, address),
            Err(Error::InvalidTransferLength)
        ));
        assert!(matches!(
            make_transfer_command(NVM_READ, NAMESPACE_ID, 0, 9, address),
            Err(Error::InvalidTransferLength)
        ));
    }
    #[test]
    fn queue_count_feature_id_uses_cdw10_low_byte() {
        let command = make_set_queue_count_command();
        assert_eq!(command.dwords[0] as u8, ADMIN_SET_FEATURES);
        assert_eq!(command.dwords[10] & 0xff, FEATURE_NUMBER_OF_QUEUES);
        assert_eq!(command.dwords[10] >> 8, 0);
        assert_eq!(command.dwords[11], 0);
    }
    #[test]
    fn queue_layouts_are_page_aligned_and_use_standard_entry_sizes() {
        let sq = SubmissionQueue([EMPTY_COMMAND; QUEUE_DEPTH]);
        let cq = CompletionQueue([EMPTY_COMPLETION; QUEUE_DEPTH]);
        assert_eq!((&sq as *const SubmissionQueue as usize) % PAGE_BYTES, 0);
        assert_eq!((&cq as *const CompletionQueue as usize) % PAGE_BYTES, 0);
        assert_eq!(core::mem::size_of::<Command>(), 64);
        assert_eq!(core::mem::size_of::<Completion>(), 16);
        assert!(core::mem::size_of::<SubmissionQueue>() >= QUEUE_DEPTH * 64);
        assert!(core::mem::size_of::<CompletionQueue>() >= QUEUE_DEPTH * 16);
    }
}
