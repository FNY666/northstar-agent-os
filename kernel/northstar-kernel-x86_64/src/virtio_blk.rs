//! Synchronous modern VirtIO 1.x PCI block driver for the BIOS kernel.
//!
//! The driver deliberately uses one split queue and one outstanding request at a
//! time. DMA objects are static, identity-mapped kernel memory below 4 GiB. The
//! driver requires both VIRTIO_F_VERSION_1 and VIRTIO_BLK_F_FLUSH so the
//! SectorDevice durability contract never silently degrades to a no-op.

use core::arch::asm;
use core::hint::spin_loop;
use core::ptr::{addr_of, addr_of_mut, copy_nonoverlapping, read_volatile, write_volatile};
use core::sync::atomic::{fence, AtomicBool, AtomicU32, Ordering};

use crate::pci::{self, PciAddress, PciDevice};

const PCI_VENDOR_VIRTIO: u16 = 0x1af4;
const PCI_DEVICE_BLOCK_TRANSITIONAL: u16 = 0x1001;
const PCI_DEVICE_BLOCK_MODERN: u16 = 0x1042;
const PCI_COMMAND: u8 = 0x04;
const PCI_BAR0: u8 = 0x10;
const PCI_COMMAND_MEMORY: u16 = 1 << 1;
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
const PCI_COMMAND_INTX_DISABLE: u16 = 1 << 10;
const PCI_STATUS_CAPABILITIES: u32 = 1 << 20;
const PCI_CAP_VENDOR_SPECIFIC: u8 = 0x09;
const CAP_COMMON_CONFIG: u8 = 1;
const CAP_NOTIFY_CONFIG: u8 = 2;
const CAP_DEVICE_CONFIG: u8 = 4;
const CAP_ISR_CONFIG: u8 = 3;
const CAP_PCI_CONFIG: u8 = 5;
const CAP_SHARED_MEMORY_CONFIG: u8 = 8;
const MAX_PCI_CAPABILITIES: usize = 48;
const MAX_QUEUE_SIZE: usize = 8;
const SECTOR_BYTES: usize = 512;
const MAX_DEVICE_POLLS: usize = 10_000_000;
const STATUS_ACKNOWLEDGE: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FEATURES_OK: u8 = 8;
const STATUS_FAILED: u8 = 128;
const FEATURE_BLK_FLUSH: u32 = 1 << 9;
const FEATURE_VERSION_1: u32 = 1;
const REQUEST_IN: u32 = 0;
const REQUEST_OUT: u32 = 1;
const REQUEST_FLUSH: u32 = 4;
const DESC_NEXT: u16 = 1;
const DESC_WRITE: u16 = 2;
const DEVICE_STATUS_OK: u8 = 0;
const DEVICE_STATUS_IOERR: u8 = 1;
const DEVICE_STATUS_UNSUPPORTED: u8 = 2;
const COMMON_DEVICE_FEATURE_SELECT: usize = 0;
const COMMON_DEVICE_FEATURE: usize = 4;
const COMMON_DRIVER_FEATURE_SELECT: usize = 8;
const COMMON_DRIVER_FEATURE: usize = 12;
const COMMON_MSIX_CONFIG: usize = 16;
const COMMON_NUM_QUEUES: usize = 18;
const COMMON_DEVICE_STATUS: usize = 20;
const COMMON_CONFIG_GENERATION: usize = 21;
const COMMON_QUEUE_SELECT: usize = 22;
const COMMON_QUEUE_SIZE: usize = 24;
const COMMON_QUEUE_MSIX_VECTOR: usize = 26;
const COMMON_QUEUE_ENABLE: usize = 28;
const COMMON_QUEUE_NOTIFY_OFFSET: usize = 30;
const COMMON_QUEUE_DESC: usize = 32;
const COMMON_QUEUE_DRIVER: usize = 40;
const COMMON_QUEUE_DEVICE: usize = 48;
const AVAIL_OFFSET: usize = 128;
const USED_OFFSET: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    UnsupportedDevice,
    Config(pci::ConfigError),
    MissingCapabilities,
    MalformedCapabilityListAt { offset: u8, header: u32 },
    MissingRequiredCapability,
    UnsupportedBar,
    InvalidBar,
    MmioMapFailed,
    InvalidCapabilityRange,
    DeviceResetTimeout,
    FeatureNegotiationFailed,
    FlushUnsupported,
    NoRequestQueue,
    QueueTooSmall,
    QueueInitializationFailed,
    InvalidCapacity,
    CapacityTooLarge,
    LbaOutOfRange,
    InvalidTransferLength,
    DeviceTimeout,
    DeviceIoError,
    DeviceRejectedRequest,
    MalformedUsedRing,
    NotInitialized,
}

impl Error {
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::UnsupportedDevice => 1,
            Self::Config(_) => 2,
            Self::MissingCapabilities => 3,
            Self::MalformedCapabilityListAt { .. } => 4,
            Self::MissingRequiredCapability => 5,
            Self::UnsupportedBar => 6,
            Self::InvalidBar => 7,
            Self::MmioMapFailed => 8,
            Self::InvalidCapabilityRange => 9,
            Self::DeviceResetTimeout => 10,
            Self::FeatureNegotiationFailed => 11,
            Self::FlushUnsupported => 12,
            Self::NoRequestQueue => 13,
            Self::QueueTooSmall => 14,
            Self::QueueInitializationFailed => 15,
            Self::InvalidCapacity => 16,
            Self::CapacityTooLarge => 17,
            Self::LbaOutOfRange => 18,
            Self::InvalidTransferLength => 19,
            Self::DeviceTimeout => 20,
            Self::DeviceIoError => 21,
            Self::DeviceRejectedRequest => 22,
            Self::MalformedUsedRing => 23,
            Self::NotInitialized => 24,
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedDevice => "unsupported_device",
            Self::Config(_) => "pci_config",
            Self::MissingCapabilities => "missing_capabilities",
            Self::MalformedCapabilityListAt { .. } => "malformed_capability_list",
            Self::MissingRequiredCapability => "missing_required_capability",
            Self::UnsupportedBar => "unsupported_bar",
            Self::InvalidBar => "invalid_bar",
            Self::MmioMapFailed => "mmio_map_failed",
            Self::InvalidCapabilityRange => "invalid_capability_range",
            Self::DeviceResetTimeout => "device_reset_timeout",
            Self::FeatureNegotiationFailed => "feature_negotiation_failed",
            Self::FlushUnsupported => "flush_unsupported",
            Self::NoRequestQueue => "no_request_queue",
            Self::QueueTooSmall => "queue_too_small",
            Self::QueueInitializationFailed => "queue_initialization_failed",
            Self::InvalidCapacity => "invalid_capacity",
            Self::CapacityTooLarge => "capacity_too_large",
            Self::LbaOutOfRange => "lba_out_of_range",
            Self::InvalidTransferLength => "invalid_transfer_length",
            Self::DeviceTimeout => "device_timeout",
            Self::DeviceIoError => "device_io_error",
            Self::DeviceRejectedRequest => "device_rejected_request",
            Self::MalformedUsedRing => "malformed_used_ring",
            Self::NotInitialized => "not_initialized",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DeviceInfo {
    pub(crate) sector_count: u32,
    pub(crate) pci: PciAddress,
}

#[derive(Clone, Copy)]
struct Capability {
    bar: u8,
    offset: u32,
    length: u32,
}

#[derive(Clone, Copy)]
struct NotifyCapability {
    bar: u8,
    offset: u32,
    length: u32,
    multiplier: u32,
}

#[derive(Clone, Copy)]
struct Capabilities {
    common: Option<Capability>,
    notify: Option<NotifyCapability>,
    device: Option<Capability>,
}

#[derive(Clone, Copy)]
struct BarInfo {
    base: u64,
    size: u64,
}

#[derive(Clone, Copy)]
struct Driver {
    notify: u64,
    sector_count: u32,
    queue_size: u16,
}

impl Driver {
    const EMPTY: Self = Self {
        notify: 0,
        sector_count: 0,
        queue_size: 0,
    };
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Descriptor {
    address: u64,
    length: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UsedElement {
    id: u32,
    length: u32,
}

const EMPTY_DESCRIPTOR: Descriptor = Descriptor {
    address: 0,
    length: 0,
    flags: 0,
    next: 0,
};
const EMPTY_USED: UsedElement = UsedElement { id: 0, length: 0 };

#[repr(C, align(4096))]
struct VirtQueue {
    descriptors: [Descriptor; MAX_QUEUE_SIZE],
    available_flags: u16,
    available_index: u16,
    available_ring: [u16; MAX_QUEUE_SIZE],
    used_event: u16,
    _alignment_padding: [u8; USED_OFFSET - (16 * MAX_QUEUE_SIZE + 4 + 2 * MAX_QUEUE_SIZE + 2)],
    used_flags: u16,
    used_index: u16,
    used_ring: [UsedElement; MAX_QUEUE_SIZE],
    available_event: u16,
}

impl VirtQueue {
    const fn empty() -> Self {
        Self {
            descriptors: [EMPTY_DESCRIPTOR; MAX_QUEUE_SIZE],
            available_flags: 1,
            available_index: 0,
            available_ring: [0; MAX_QUEUE_SIZE],
            used_event: 0,
            _alignment_padding: [0; USED_OFFSET
                - (16 * MAX_QUEUE_SIZE + 4 + 2 * MAX_QUEUE_SIZE + 2)],
            used_flags: 0,
            used_index: 0,
            used_ring: [EMPTY_USED; MAX_QUEUE_SIZE],
            available_event: 0,
        }
    }
}

#[repr(C, align(16))]
struct RequestArea {
    request_type: u32,
    reserved: u32,
    sector: u64,
    data: [u8; SECTOR_BYTES],
    status: u8,
}

impl RequestArea {
    const fn empty() -> Self {
        Self {
            request_type: 0,
            reserved: 0,
            sector: 0,
            data: [0; SECTOR_BYTES],
            status: 0xff,
        }
    }
}

static mut VIRTQUEUE: VirtQueue = VirtQueue::empty();
static mut REQUEST: RequestArea = RequestArea::empty();
static mut DRIVER: Driver = Driver::EMPTY;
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

/// Enumerate PCI functions and initialize the first VirtIO block controller.
/// Unsupported or malformed matching devices fail closed instead of selecting
/// an ATA fallback that could point at a different disk.
pub(crate) unsafe fn discover_and_initialize(
    map_mmio: fn(u64, u32) -> bool,
) -> Result<Option<DeviceInfo>, Error> {
    if is_ready() {
        let driver = unsafe { addr_of!(DRIVER).read() };
        return Ok(Some(DeviceInfo {
            sector_count: driver.sector_count,
            pci: PciAddress {
                bus: 0,
                device: 0,
                function: 0,
            },
        }));
    }
    let mut selected = None;
    pci::enumerate(
        |address, register| unsafe { pci::read_config(address, register).unwrap_or(u32::MAX) },
        |device| {
            if selected.is_none() && is_virtio_block_device(device) {
                selected = Some(device);
            }
        },
    );
    match selected {
        Some(device) => unsafe { initialize(device, map_mmio).map(Some) },
        None => Ok(None),
    }
}

fn is_virtio_block_device(device: PciDevice) -> bool {
    device.vendor_id == PCI_VENDOR_VIRTIO
        && matches!(
            device.device_id,
            PCI_DEVICE_BLOCK_TRANSITIONAL | PCI_DEVICE_BLOCK_MODERN
        )
}

fn capability_fits_bar(offset: u32, length: u32, bar_size: u64) -> bool {
    length != 0
        && offset
            .checked_add(length)
            .is_some_and(|end| u64::from(end) <= bar_size)
}

fn config_type_has_bar(config_type: u8) -> bool {
    matches!(
        config_type,
        CAP_COMMON_CONFIG | CAP_NOTIFY_CONFIG | CAP_DEVICE_CONFIG
    )
}

fn expected_used_length(request_type: u32) -> u32 {
    if request_type == REQUEST_IN {
        (SECTOR_BYTES + 1) as u32
    } else {
        1
    }
}

unsafe fn initialize(
    device: PciDevice,
    map_mmio: fn(u64, u32) -> bool,
) -> Result<DeviceInfo, Error> {
    let capabilities = find_capabilities(device.address)?;
    let common_cap = capabilities
        .common
        .ok_or(Error::MissingRequiredCapability)?;
    let notify_cap = capabilities
        .notify
        .ok_or(Error::MissingRequiredCapability)?;
    let device_cap = capabilities
        .device
        .ok_or(Error::MissingRequiredCapability)?;
    if common_cap.length < 60 || notify_cap.length < 20 || device_cap.length < 8 {
        return Err(Error::InvalidCapabilityRange);
    }

    let command_register =
        unsafe { pci::read_config(device.address, PCI_COMMAND) }.map_err(Error::Config)? as u16;
    unsafe {
        pci::write_config(
            device.address,
            PCI_COMMAND,
            u32::from(
                command_register
                    | PCI_COMMAND_MEMORY
                    | PCI_COMMAND_BUS_MASTER
                    | PCI_COMMAND_INTX_DISABLE,
            ),
        )
        .map_err(Error::Config)?;
    }
    let enabled =
        unsafe { pci::read_config(device.address, PCI_COMMAND) }.map_err(Error::Config)? as u16;
    if enabled & (PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER)
        != (PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER)
    {
        return Err(Error::UnsupportedDevice);
    }

    let mut bars: [Option<BarInfo>; 6] = [None; 6];
    let common = resolve_capability(device.address, common_cap, map_mmio, &mut bars)?;
    let notify_bar = probe_bar(device.address, notify_cap.bar)?;
    bars[notify_cap.bar as usize] = Some(notify_bar);
    if !capability_fits_bar(notify_cap.offset, notify_cap.length, notify_bar.size) {
        return Err(Error::InvalidCapabilityRange);
    }
    if notify_bar.size > u32::MAX as u64 || !map_mmio(notify_bar.base, notify_bar.size as u32) {
        return Err(Error::MmioMapFailed);
    }
    let device_config = resolve_capability(device.address, device_cap, map_mmio, &mut bars)?;

    let notify_base = notify_bar
        .base
        .checked_add(u64::from(notify_cap.offset))
        .ok_or(Error::InvalidCapabilityRange)?;
    let common_status = unsafe { common.add(COMMON_DEVICE_STATUS) };
    unsafe { write_volatile(common_status, 0u8) };
    let mut reset = false;
    for _ in 0..MAX_DEVICE_POLLS {
        if unsafe { read_volatile(common_status) } == 0 {
            reset = true;
            break;
        }
        spin_loop();
    }
    if !reset {
        return Err(Error::DeviceResetTimeout);
    }

    unsafe { write_volatile(common.add(COMMON_DEVICE_STATUS), STATUS_ACKNOWLEDGE) };
    unsafe {
        write_volatile(
            common.add(COMMON_DEVICE_STATUS),
            STATUS_ACKNOWLEDGE | STATUS_DRIVER,
        )
    };
    unsafe { write_volatile(common.add(COMMON_MSIX_CONFIG).cast::<u16>(), u16::MAX) };

    unsafe { write_volatile(common.add(COMMON_DEVICE_FEATURE_SELECT).cast::<u32>(), 0) };
    let device_features_low =
        unsafe { read_volatile(common.add(COMMON_DEVICE_FEATURE).cast::<u32>()) };
    unsafe { write_volatile(common.add(COMMON_DEVICE_FEATURE_SELECT).cast::<u32>(), 1) };
    let device_features_high =
        unsafe { read_volatile(common.add(COMMON_DEVICE_FEATURE).cast::<u32>()) };
    if device_features_low & FEATURE_BLK_FLUSH == 0 {
        unsafe { write_volatile(common_status, STATUS_FAILED) };
        return Err(Error::FlushUnsupported);
    }
    if device_features_high & FEATURE_VERSION_1 == 0 {
        unsafe { write_volatile(common_status, STATUS_FAILED) };
        return Err(Error::FeatureNegotiationFailed);
    }

    unsafe { write_volatile(common.add(COMMON_DRIVER_FEATURE_SELECT).cast::<u32>(), 0) };
    unsafe {
        write_volatile(
            common.add(COMMON_DRIVER_FEATURE).cast::<u32>(),
            FEATURE_BLK_FLUSH,
        )
    };
    unsafe { write_volatile(common.add(COMMON_DRIVER_FEATURE_SELECT).cast::<u32>(), 1) };
    unsafe {
        write_volatile(
            common.add(COMMON_DRIVER_FEATURE).cast::<u32>(),
            FEATURE_VERSION_1,
        )
    };
    unsafe {
        write_volatile(
            common_status,
            STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK,
        )
    };
    if unsafe { read_volatile(common_status) } & STATUS_FEATURES_OK == 0 {
        unsafe { write_volatile(common_status, STATUS_FAILED) };
        return Err(Error::FeatureNegotiationFailed);
    }

    let queue_count = unsafe { read_volatile(common.add(COMMON_NUM_QUEUES).cast::<u16>()) };
    if queue_count == 0 {
        unsafe { write_volatile(common_status, STATUS_FAILED) };
        return Err(Error::NoRequestQueue);
    }
    unsafe { write_volatile(common.add(COMMON_QUEUE_SELECT).cast::<u16>(), 0) };
    let max_queue_size = unsafe { read_volatile(common.add(COMMON_QUEUE_SIZE).cast::<u16>()) };
    if usize::from(max_queue_size) < MAX_QUEUE_SIZE {
        unsafe { write_volatile(common_status, STATUS_FAILED) };
        return Err(Error::QueueTooSmall);
    }
    unsafe {
        write_volatile(
            common.add(COMMON_QUEUE_SIZE).cast::<u16>(),
            MAX_QUEUE_SIZE as u16,
        )
    };
    unsafe { write_volatile(common.add(COMMON_QUEUE_MSIX_VECTOR).cast::<u16>(), u16::MAX) };
    let notify_offset =
        unsafe { read_volatile(common.add(COMMON_QUEUE_NOTIFY_OFFSET).cast::<u16>()) };
    let notify_delta = u32::from(notify_offset)
        .checked_mul(notify_cap.multiplier)
        .ok_or(Error::InvalidCapabilityRange)?;
    if notify_delta
        .checked_add(2)
        .ok_or(Error::InvalidCapabilityRange)?
        > notify_cap.length
    {
        unsafe { write_volatile(common_status, STATUS_FAILED) };
        return Err(Error::InvalidCapabilityRange);
    }
    let notify = notify_base
        .checked_add(u64::from(notify_delta))
        .ok_or(Error::InvalidCapabilityRange)?;

    let queue = addr_of_mut!(VIRTQUEUE);
    unsafe { core::ptr::write_bytes(queue.cast::<u8>(), 0, core::mem::size_of::<VirtQueue>()) };
    unsafe { write_volatile(addr_of_mut!((*queue).available_flags), 1) };
    let descriptor_address = queue as u64;
    let available_address = descriptor_address + AVAIL_OFFSET as u64;
    let used_address = descriptor_address + USED_OFFSET as u64;
    let queue_end = descriptor_address
        .checked_add(core::mem::size_of::<VirtQueue>() as u64)
        .ok_or(Error::QueueInitializationFailed)?;
    if descriptor_address >= (1u64 << 32)
        || available_address >= (1u64 << 32)
        || used_address >= (1u64 << 32)
        || queue_end > (1u64 << 32)
    {
        unsafe { write_volatile(common_status, STATUS_FAILED) };
        return Err(Error::QueueInitializationFailed);
    }
    unsafe {
        write_volatile(
            common.add(COMMON_QUEUE_DESC).cast::<u64>(),
            descriptor_address,
        )
    };
    unsafe {
        write_volatile(
            common.add(COMMON_QUEUE_DRIVER).cast::<u64>(),
            available_address,
        )
    };
    unsafe { write_volatile(common.add(COMMON_QUEUE_DEVICE).cast::<u64>(), used_address) };
    fence(Ordering::Release);
    unsafe { write_volatile(common.add(COMMON_QUEUE_ENABLE).cast::<u16>(), 1) };
    if unsafe { read_volatile(common.add(COMMON_QUEUE_ENABLE).cast::<u16>()) } != 1 {
        unsafe { write_volatile(common_status, STATUS_FAILED) };
        return Err(Error::QueueInitializationFailed);
    }

    let sector_count = read_stable_capacity(common, device_config)?;
    if sector_count == 0 {
        unsafe { write_volatile(common_status, STATUS_FAILED) };
        return Err(Error::InvalidCapacity);
    }
    if sector_count > u32::MAX as u64 {
        unsafe { write_volatile(common_status, STATUS_FAILED) };
        return Err(Error::CapacityTooLarge);
    }

    unsafe {
        write_volatile(
            common_status,
            STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
        )
    };
    let status = unsafe { read_volatile(common_status) };
    if status & STATUS_DRIVER_OK == 0 || status & STATUS_FAILED != 0 {
        return Err(Error::FeatureNegotiationFailed);
    }
    let driver = Driver {
        notify,
        sector_count: sector_count as u32,
        queue_size: MAX_QUEUE_SIZE as u16,
    };
    unsafe { write_volatile(addr_of_mut!(DRIVER), driver) };
    DRIVER_READY.store(true, Ordering::Release);
    Ok(DeviceInfo {
        sector_count: sector_count as u32,
        pci: device.address,
    })
}

fn read_stable_capacity(common: *mut u8, device: *mut u8) -> Result<u64, Error> {
    for _ in 0..32 {
        let before = unsafe { read_volatile(common.add(COMMON_CONFIG_GENERATION)) };
        let capacity = unsafe { read_volatile(device.cast::<u64>()) };
        fence(Ordering::Acquire);
        let after = unsafe { read_volatile(common.add(COMMON_CONFIG_GENERATION)) };
        if before == after {
            return Ok(capacity);
        }
    }
    Err(Error::InvalidCapacity)
}

fn find_capabilities(address: PciAddress) -> Result<Capabilities, Error> {
    let status = unsafe { pci::read_config(address, PCI_COMMAND) }.map_err(Error::Config)?;
    if status & PCI_STATUS_CAPABILITIES == 0 {
        return Err(Error::MissingCapabilities);
    }
    let mut pointer = unsafe { pci::read_config(address, 0x34) }.map_err(Error::Config)? as u8;
    if pointer == 0 {
        return Err(Error::MalformedCapabilityListAt {
            offset: pointer,
            header: 0,
        });
    }
    let mut visited = [0u64; 4];
    let mut output = Capabilities {
        common: None,
        notify: None,
        device: None,
    };
    for _ in 0..MAX_PCI_CAPABILITIES {
        if !(0x40..=0xfc).contains(&pointer) || pointer & 3 != 0 {
            return Err(Error::MalformedCapabilityListAt {
                offset: pointer,
                header: 0,
            });
        }
        let slot = pointer as usize / 4;
        let mask = 1u64 << (slot % 64);
        if visited[slot / 64] & mask != 0 {
            return Err(Error::MalformedCapabilityListAt {
                offset: pointer,
                header: 0,
            });
        }
        visited[slot / 64] |= mask;
        let header = unsafe { pci::read_config(address, pointer) }.map_err(Error::Config)?;
        let next = (header >> 8) as u8;
        if header as u8 == PCI_CAP_VENDOR_SPECIFIC {
            let capability_length = (header >> 16) as u8;
            let config_type = (header >> 24) as u8;
            if capability_length < 16 || u16::from(pointer) + u16::from(capability_length) > 0x100 {
                return Err(Error::MalformedCapabilityListAt {
                    offset: pointer,
                    header,
                });
            }
            if config_type_has_bar(config_type) {
                let details = unsafe {
                    pci::read_config(
                        address,
                        pointer
                            .checked_add(4)
                            .ok_or(Error::MalformedCapabilityListAt {
                                offset: pointer,
                                header,
                            })?,
                    )
                }
                .map_err(Error::Config)?;
                let bar = (details & 0xff) as u8;
                let offset = unsafe {
                    pci::read_config(
                        address,
                        pointer
                            .checked_add(8)
                            .ok_or(Error::MalformedCapabilityListAt {
                                offset: pointer,
                                header,
                            })?,
                    )
                }
                .map_err(Error::Config)?;
                let length = unsafe {
                    pci::read_config(
                        address,
                        pointer
                            .checked_add(12)
                            .ok_or(Error::MalformedCapabilityListAt {
                                offset: pointer,
                                header,
                            })?,
                    )
                }
                .map_err(Error::Config)?;
                if bar >= 6 || length == 0 || offset.checked_add(length).is_none() {
                    return Err(Error::MalformedCapabilityListAt {
                        offset: pointer,
                        header,
                    });
                }
                let capability = Capability {
                    bar,
                    offset,
                    length,
                };
                match config_type {
                    CAP_COMMON_CONFIG => {
                        if output.common.replace(capability).is_some() {
                            return Err(Error::MalformedCapabilityListAt {
                                offset: pointer,
                                header,
                            });
                        }
                    }
                    CAP_NOTIFY_CONFIG => {
                        if capability_length < 20 || output.notify.is_some() {
                            return Err(Error::MalformedCapabilityListAt {
                                offset: pointer,
                                header,
                            });
                        }
                        let multiplier = unsafe {
                            pci::read_config(
                                address,
                                pointer.checked_add(16).ok_or(
                                    Error::MalformedCapabilityListAt {
                                        offset: pointer,
                                        header,
                                    },
                                )?,
                            )
                        }
                        .map_err(Error::Config)?;
                        if multiplier == 0 {
                            return Err(Error::MalformedCapabilityListAt {
                                offset: pointer,
                                header,
                            });
                        }
                        output.notify = Some(NotifyCapability {
                            bar,
                            offset,
                            length,
                            multiplier,
                        });
                    }
                    CAP_DEVICE_CONFIG => {
                        if output.device.replace(capability).is_some() {
                            return Err(Error::MalformedCapabilityListAt {
                                offset: pointer,
                                header,
                            });
                        }
                    }
                    _ => unreachable!(),
                }
            }
        }
        if next == 0 {
            return Ok(output);
        }
        pointer = next;
    }
    Err(Error::MalformedCapabilityListAt {
        offset: pointer,
        header: 0,
    })
}

unsafe fn resolve_capability(
    address: PciAddress,
    capability: Capability,
    map_mmio: fn(u64, u32) -> bool,
    bars: &mut [Option<BarInfo>; 6],
) -> Result<*mut u8, Error> {
    let bar = match bars[capability.bar as usize] {
        Some(bar) => bar,
        None => {
            let bar = unsafe { probe_bar(address, capability.bar) }?;
            bars[capability.bar as usize] = Some(bar);
            bar
        }
    };
    if !capability_fits_bar(capability.offset, capability.length, bar.size) {
        return Err(Error::InvalidCapabilityRange);
    }
    if bar.size > u32::MAX as u64 || !map_mmio(bar.base, bar.size as u32) {
        return Err(Error::MmioMapFailed);
    }
    Ok((bar.base + u64::from(capability.offset)) as *mut u8)
}

unsafe fn probe_bar(address: PciAddress, index: u8) -> Result<BarInfo, Error> {
    if index >= 6 {
        return Err(Error::InvalidBar);
    }
    let register = PCI_BAR0 + index * 4;
    let original_low = unsafe { pci::read_config(address, register) }.map_err(Error::Config)?;
    if original_low & 1 != 0 {
        return Err(Error::UnsupportedBar);
    }
    let bar_type = (original_low >> 1) & 3;
    if bar_type == 1 || bar_type == 3 {
        return Err(Error::UnsupportedBar);
    }
    let is_64 = bar_type == 2;
    if is_64 && index == 5 {
        return Err(Error::InvalidBar);
    }
    let original_high = if is_64 {
        unsafe { pci::read_config(address, register + 4) }.map_err(Error::Config)?
    } else {
        0
    };
    unsafe { pci::write_config(address, register, u32::MAX) }.map_err(Error::Config)?;
    if is_64 {
        unsafe { pci::write_config(address, register + 4, u32::MAX) }.map_err(Error::Config)?;
    }
    let mask_low = unsafe { pci::read_config(address, register) }.map_err(Error::Config)?;
    let mask_high = if is_64 {
        unsafe { pci::read_config(address, register + 4) }.map_err(Error::Config)?
    } else {
        0
    };
    if is_64 {
        unsafe { pci::write_config(address, register + 4, original_high) }
            .map_err(Error::Config)?;
    }
    unsafe { pci::write_config(address, register, original_low) }.map_err(Error::Config)?;

    let base = (u64::from(original_high) << 32) | u64::from(original_low & 0xffff_fff0);
    let mask = if is_64 {
        (u64::from(mask_high) << 32) | u64::from(mask_low & 0xffff_fff0)
    } else {
        u64::from(mask_low & 0xffff_fff0)
    };
    let size = if is_64 {
        (!mask).wrapping_add(1)
    } else {
        u64::from((!(mask as u32)).wrapping_add(1))
    };
    if base == 0
        || (is_64 && original_high != 0)
        || size < 4096
        || !size.is_power_of_two()
        || base.checked_add(size).is_none()
        || (base & (size - 1)) != 0
    {
        return Err(Error::InvalidBar);
    }
    Ok(BarInfo { base, size })
}

pub(crate) fn read_sector(lba: u32, output: &mut [u8; SECTOR_BYTES]) -> Result<(), Error> {
    let driver = get_driver()?;
    if lba >= driver.sector_count {
        return Err(Error::LbaOutOfRange);
    }
    let _guard = InterruptGuard::acquire();
    unsafe { submit_request(driver, REQUEST_IN, lba, true)? };
    let request = addr_of!(REQUEST);
    unsafe {
        copy_nonoverlapping(
            addr_of!((*request).data).cast::<u8>(),
            output.as_mut_ptr(),
            SECTOR_BYTES,
        )
    };
    Ok(())
}

pub(crate) fn write_sector(lba: u32, input: &[u8; SECTOR_BYTES]) -> Result<(), Error> {
    let driver = get_driver()?;
    if lba >= driver.sector_count {
        return Err(Error::LbaOutOfRange);
    }
    let _guard = InterruptGuard::acquire();
    let request = addr_of_mut!(REQUEST);
    unsafe {
        copy_nonoverlapping(
            input.as_ptr(),
            addr_of_mut!((*request).data).cast::<u8>(),
            SECTOR_BYTES,
        )
    };
    unsafe { submit_request(driver, REQUEST_OUT, lba, true) }
}

pub(crate) fn read_sectors(lba: u32, output: &mut [u8]) -> Result<(), Error> {
    if output.len() % SECTOR_BYTES != 0 {
        return Err(Error::InvalidTransferLength);
    }
    let count = output.len() / SECTOR_BYTES;
    if count > u32::MAX as usize || lba.checked_add(count as u32).is_none() {
        return Err(Error::LbaOutOfRange);
    }
    for (index, chunk) in output.chunks_exact_mut(SECTOR_BYTES).enumerate() {
        let sector: &mut [u8; SECTOR_BYTES] =
            chunk.try_into().map_err(|_| Error::InvalidTransferLength)?;
        read_sector(lba + index as u32, sector)?;
    }
    Ok(())
}

pub(crate) fn write_sectors(lba: u32, input: &[u8]) -> Result<(), Error> {
    if input.len() % SECTOR_BYTES != 0 {
        return Err(Error::InvalidTransferLength);
    }
    let count = input.len() / SECTOR_BYTES;
    if count > u32::MAX as usize || lba.checked_add(count as u32).is_none() {
        return Err(Error::LbaOutOfRange);
    }
    for (index, chunk) in input.chunks_exact(SECTOR_BYTES).enumerate() {
        let sector: &[u8; SECTOR_BYTES] =
            chunk.try_into().map_err(|_| Error::InvalidTransferLength)?;
        write_sector(lba + index as u32, sector)?;
    }
    Ok(())
}

pub(crate) fn flush() -> Result<(), Error> {
    let driver = get_driver()?;
    let _guard = InterruptGuard::acquire();
    unsafe { submit_request(driver, REQUEST_FLUSH, 0, false)? };
    FLUSH_COUNT.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn get_driver() -> Result<Driver, Error> {
    if !is_ready() {
        return Err(Error::NotInitialized);
    }
    Ok(unsafe { addr_of!(DRIVER).read() })
}

unsafe fn submit_request(
    driver: Driver,
    request_type: u32,
    sector: u32,
    has_data: bool,
) -> Result<(), Error> {
    let request = addr_of_mut!(REQUEST);
    unsafe {
        write_volatile(addr_of_mut!((*request).request_type), request_type);
        write_volatile(addr_of_mut!((*request).reserved), 0);
        write_volatile(addr_of_mut!((*request).sector), u64::from(sector));
        write_volatile(addr_of_mut!((*request).status), 0xff);
    }
    let header_address = request as u64;
    let data_address = unsafe { addr_of_mut!((*request).data) as u64 };
    let status_address = unsafe { addr_of_mut!((*request).status) as u64 };
    if driver.queue_size < 3
        || usize::from(driver.queue_size) > MAX_QUEUE_SIZE
        || header_address
            .checked_add(16)
            .is_none_or(|end| end > (1u64 << 32))
        || data_address
            .checked_add(SECTOR_BYTES as u64)
            .is_none_or(|end| end > (1u64 << 32))
        || status_address >= (1u64 << 32)
    {
        return Err(Error::QueueInitializationFailed);
    }
    let queue = addr_of_mut!(VIRTQUEUE);
    let descriptors = unsafe { addr_of_mut!((*queue).descriptors).cast::<Descriptor>() };
    unsafe {
        write_volatile(
            descriptors,
            Descriptor {
                address: header_address,
                length: 16,
                flags: DESC_NEXT,
                next: if has_data { 1 } else { 2 },
            },
        )
    };
    if has_data {
        unsafe {
            write_volatile(
                descriptors.add(1),
                Descriptor {
                    address: data_address,
                    length: SECTOR_BYTES as u32,
                    flags: DESC_NEXT
                        | if request_type == REQUEST_IN {
                            DESC_WRITE
                        } else {
                            0
                        },
                    next: 2,
                },
            );
        }
    }
    unsafe {
        write_volatile(
            descriptors.add(2),
            Descriptor {
                address: status_address,
                length: 1,
                flags: DESC_WRITE,
                next: 0,
            },
        )
    };
    let old_available = unsafe { read_volatile(addr_of!((*queue).available_index)) };
    let old_used = unsafe { read_volatile(addr_of!((*queue).used_index)) };
    let ring_slot = usize::from(old_available % driver.queue_size);
    unsafe {
        write_volatile(
            addr_of_mut!((*queue).available_ring)
                .cast::<u16>()
                .add(ring_slot),
            0,
        )
    };
    fence(Ordering::Release);
    unsafe {
        write_volatile(
            addr_of_mut!((*queue).available_index),
            old_available.wrapping_add(1),
        )
    };
    fence(Ordering::SeqCst);
    unsafe { write_volatile(driver.notify as *mut u16, 0) };

    let expected_used = old_used.wrapping_add(1);
    let mut completed = false;
    for _ in 0..MAX_DEVICE_POLLS {
        if unsafe { read_volatile(addr_of!((*queue).used_index)) } == expected_used {
            completed = true;
            break;
        }
        spin_loop();
    }
    if !completed {
        return Err(Error::DeviceTimeout);
    }
    fence(Ordering::Acquire);
    let used_slot = usize::from(old_used % driver.queue_size);
    let used = unsafe {
        read_volatile(
            addr_of!((*queue).used_ring)
                .cast::<UsedElement>()
                .add(used_slot),
        )
    };
    let expected_length = expected_used_length(request_type);
    if used.id != 0 || used.length != expected_length {
        return Err(Error::MalformedUsedRing);
    }
    let status = unsafe { read_volatile(addr_of!((*request).status)) };
    match status {
        DEVICE_STATUS_OK => Ok(()),
        DEVICE_STATUS_IOERR => Err(Error::DeviceIoError),
        DEVICE_STATUS_UNSUPPORTED => Err(Error::DeviceRejectedRequest),
        _ => Err(Error::MalformedUsedRing),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_layout_keeps_used_ring_on_legacy_page_boundary() {
        let queue = VirtQueue::empty();
        let base = &queue as *const VirtQueue as usize;
        assert_eq!((base + AVAIL_OFFSET) % 2, 0);
        assert_eq!((base + USED_OFFSET) % 4096, 0);
        assert_eq!(core::mem::size_of::<VirtQueue>() % 4096, 0);
        assert_eq!(core::mem::size_of::<Descriptor>(), 16);
        assert_eq!(core::mem::size_of::<UsedElement>(), 8);
    }

    #[test]
    fn virtio_features_require_flush_and_modern_version() {
        assert_eq!(FEATURE_BLK_FLUSH, 1 << 9);
        assert_eq!(FEATURE_VERSION_1, 1);
        assert_eq!(STATUS_FEATURES_OK, 8);
    }

    #[test]
    fn capability_ranges_reject_overflow_and_bar_overrun() {
        assert!(capability_fits_bar(0x100, 0x20, 0x120));
        assert!(!capability_fits_bar(0x100, 0x21, 0x120));
        assert!(!capability_fits_bar(u32::MAX, 1, u64::MAX));
        assert!(!capability_fits_bar(0, 0, 0x1000));
    }

    #[test]
    fn non_bar_vendor_capabilities_are_not_interpreted_as_bar_regions() {
        assert!(config_type_has_bar(CAP_COMMON_CONFIG));
        assert!(config_type_has_bar(CAP_NOTIFY_CONFIG));
        assert!(config_type_has_bar(CAP_DEVICE_CONFIG));
        assert!(!config_type_has_bar(CAP_ISR_CONFIG));
        assert!(!config_type_has_bar(CAP_PCI_CONFIG));
        assert!(!config_type_has_bar(CAP_SHARED_MEMORY_CONFIG));
        assert!(!config_type_has_bar(0xff));
    }

    #[test]
    fn device_match_is_limited_to_virtio_block_ids() {
        let mut device = PciDevice {
            address: PciAddress {
                bus: 0,
                device: 5,
                function: 0,
            },
            vendor_id: PCI_VENDOR_VIRTIO,
            device_id: PCI_DEVICE_BLOCK_MODERN,
            class_code: 0x010000,
            header_type: 0,
        };
        assert!(is_virtio_block_device(device));
        device.device_id = PCI_DEVICE_BLOCK_TRANSITIONAL;
        assert!(is_virtio_block_device(device));
        device.device_id = 0x1041;
        assert!(!is_virtio_block_device(device));
        device.device_id = PCI_DEVICE_BLOCK_MODERN;
        device.vendor_id = 0x1234;
        assert!(!is_virtio_block_device(device));
    }

    #[test]
    fn device_writable_used_length_matches_block_request_direction() {
        assert_eq!(expected_used_length(REQUEST_IN), 513);
        assert_eq!(expected_used_length(REQUEST_OUT), 1);
        assert_eq!(expected_used_length(REQUEST_FLUSH), 1);
    }

    #[test]
    fn error_codes_are_stable_and_unique() {
        let codes = [
            Error::UnsupportedDevice,
            Error::Config(pci::ConfigError::DeviceOutOfRange),
            Error::MissingCapabilities,
            Error::MalformedCapabilityListAt {
                offset: 0,
                header: 0,
            },
            Error::MissingRequiredCapability,
            Error::UnsupportedBar,
            Error::InvalidBar,
            Error::MmioMapFailed,
            Error::InvalidCapabilityRange,
            Error::DeviceResetTimeout,
            Error::FeatureNegotiationFailed,
            Error::FlushUnsupported,
            Error::NoRequestQueue,
            Error::QueueTooSmall,
            Error::QueueInitializationFailed,
            Error::InvalidCapacity,
            Error::CapacityTooLarge,
            Error::LbaOutOfRange,
            Error::InvalidTransferLength,
            Error::DeviceTimeout,
            Error::DeviceIoError,
            Error::DeviceRejectedRequest,
            Error::MalformedUsedRing,
            Error::NotInitialized,
        ];
        for (index, error) in codes.iter().enumerate() {
            assert_eq!(error.code(), index as u8 + 1);
        }
    }

    #[test]
    fn notify_offset_multiplication_is_checked() {
        assert_eq!(u32::from(u16::MAX).checked_mul(4), Some(262_140));
        assert_eq!(u32::MAX.checked_mul(u32::MAX), None);
    }
}
