//! Bounded xHCI support for one directly attached HID boot keyboard or USB MSC BOT disk.
//!
//! Controller setup and MSC BOT commands use polling. The keyboard path may use
//! one xAPIC MSI after the IDT and Local APIC are ready; unsupported MSI keeps
//! the existing TTY polling path. A directly attached polling Boot keyboard may
//! reconnect only after the old controller is observed Halted and PCI BME is
//! read back disabled. The DMA arena is static kernel BSS, identity-mapped, and
//! retained for the controller's lifetime. Hubs, general HID descriptors, MSC
//! reconnect/writes/UAS/multiple LUNs, MSI reconnect, MSI-X, SMP, and x2APIC are
//! excluded.

use core::mem::{size_of, MaybeUninit};
use core::ptr::{
    addr_of, addr_of_mut, copy_nonoverlapping, read_volatile, write_bytes, write_volatile,
};
use core::sync::atomic::{fence, Ordering};

use crate::pci::{self, PciAddress, PciDevice};
use crate::usb_hid::{self, BootKeyboardDecoder, DescriptorError, KeyboardEndpoint};
use crate::usb_msc::{self, BotError, BulkEndpoints, Cbw, CswStatus};
use crate::xhci_safety::{
    event_port_id, portsc_acknowledgement_value, stop_controller_sequence, ControllerStopStatus,
    DeviceConnection, ReconnectGate, RootPortTopology, PORTSC_CCS, PORTSC_CHANGE_MASK,
};

const XHCI_CLASS_CODE: u32 = 0x0c_0330;
const PCI_COMMAND: u8 = 0x04;
const PCI_BAR0: u8 = 0x10;
const PCI_COMMAND_IO: u16 = 1 << 0;
const PCI_COMMAND_MEMORY: u16 = 1 << 1;
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
const PCI_COMMAND_INTX_DISABLE: u16 = 1 << 10;

const COMMAND_TRB_COUNT: usize = 16;
const EVENT_TRB_COUNT: usize = 128;
const TRANSFER_TRB_COUNT: usize = 64;
const CONTROL_BUFFER_BYTES: usize = 4096;
const REGISTER_SPIN_LIMIT: usize = 1_000_000;
const TRANSFER_SPIN_LIMIT: usize = 1_000_000;
const DMA_ADDRESS_LIMIT: u64 = 0x4000_0000;
const DMA_ADDRESS_MINIMUM: u64 = 0x0001_0000;
const MAX_DESCRIPTOR_BYTES: usize = 256;

const CAP_CAPLENGTH: u32 = 0x00;
const CAP_HCSPARAMS1: u32 = 0x04;
const CAP_HCSPARAMS2: u32 = 0x08;
const CAP_HCCPARAMS1: u32 = 0x10;
const CAP_DBOFF: u32 = 0x14;
const CAP_RTSOFF: u32 = 0x18;

const OP_USBCMD: u32 = 0x00;
const OP_USBSTS: u32 = 0x04;
const OP_CRCR: u32 = 0x18;
const OP_DCBAAP: u32 = 0x30;
const OP_CONFIG: u32 = 0x38;
const OP_PORTSC_BASE: u32 = 0x400;
const OP_PORTSC_STRIDE: u32 = 0x10;

const USBSTS_HCH: u32 = 1 << 0;
const USBSTS_HSE: u32 = 1 << 2;
const USBSTS_EINT: u32 = 1 << 3;
const USBSTS_CNR: u32 = 1 << 11;
const USBCMD_RUN: u32 = 1 << 0;
const USBCMD_HCRST: u32 = 1 << 1;
const USBCMD_INTE: u32 = 1 << 2;
const PORTSC_PED: u32 = 1 << 1;
const PORTSC_PR: u32 = 1 << 4;
const PORTSC_SPEED_MASK: u32 = 0x0f << 10;
const PORTSC_PP: u32 = 1 << 9;

const RT_INTERRUPTER0: u32 = 0x20;
const RT_IMAN: u32 = RT_INTERRUPTER0;
const RT_IMOD: u32 = RT_INTERRUPTER0 + 0x04;
const RT_ERSTSZ: u32 = RT_INTERRUPTER0 + 0x08;
const RT_ERSTBA: u32 = RT_INTERRUPTER0 + 0x10;
const RT_ERDP: u32 = RT_INTERRUPTER0 + 0x18;
const IMAN_IP: u32 = 1 << 0;
const IMAN_IE: u32 = 1 << 1;
const ERDP_EHB: u64 = 1 << 3;

const TRB_TYPE_SHIFT: u32 = 10;
const TRB_CYCLE: u32 = 1;
const TRB_ENT: u32 = 1 << 1;
const TRB_ISP: u32 = 1 << 2;
const TRB_CHAIN: u32 = 1 << 4;
const TRB_IOC: u32 = 1 << 5;
const TRB_IDT: u32 = 1 << 6;
const TRB_DIR_IN: u32 = 1 << 16;
const TRB_SETUP_TRT_DATA_OUT: u32 = 2 << 16;
const TRB_SETUP_TRT_DATA_IN: u32 = 3 << 16;
const TRB_TYPE_NORMAL: u32 = 1;
const TRB_TYPE_SETUP_STAGE: u32 = 2;
const TRB_TYPE_DATA_STAGE: u32 = 3;
const TRB_TYPE_STATUS_STAGE: u32 = 4;
const TRB_TYPE_LINK: u32 = 6;
const TRB_TYPE_ENABLE_SLOT: u32 = 9;
const TRB_TYPE_ADDRESS_DEVICE: u32 = 11;
const TRB_TYPE_CONFIGURE_ENDPOINT: u32 = 12;
const TRB_TYPE_EVALUATE_CONTEXT: u32 = 13;
const TRB_TYPE_TRANSFER_EVENT: u32 = 32;
const TRB_TYPE_COMMAND_COMPLETION_EVENT: u32 = 33;
const TRB_TYPE_PORT_STATUS_EVENT: u32 = 34;
const TRB_TYPE_HOST_CONTROLLER_EVENT: u32 = 37;
const COMPLETION_SUCCESS: u8 = 1;
const COMPLETION_SHORT_PACKET: u8 = 13;
const COMPLETION_STALL: u8 = 6;
const ENDPOINT_TYPE_CONTROL: u32 = 4;
const ENDPOINT_TYPE_BULK_OUT: u32 = 2;
const ENDPOINT_TYPE_INTERRUPT_IN: u32 = 7;
const ENDPOINT_TYPE_BULK_IN: u32 = 6;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    PciConfig,
    UnsupportedBar,
    InvalidBar,
    MmioMapFailed,
    ControllerTimeout,
    LegacyHandoffTimeout,
    ControllerNotReady,
    UnsupportedController,
    UnsupportedScratchpads,
    NoDevice,
    UnsupportedSpeed,
    PortResetTimeout,
    NoSlots,
    CommandTimeout,
    CommandFailed(u8),
    TransferTimeout,
    TransferFailed(u8),
    MalformedDescriptor,
    NoBootKeyboard,
    UnsupportedEndpoint,
    DmaAddressOutOfRange,
    AlreadyInitialized,
    UnsupportedDeviceClass,
    MassStorageUnavailable,
    MassStorageDescriptor,
    MassStorageBot(BotError),
    MassStorageTransferLength,
    MassStorageCommandFailed,
    MassStorageRecoveryFailed,
    MassStorageInvalidRead,
    MassStorageStall,
    DeviceDisconnected,
}

impl Error {
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::PciConfig => b"pci_config",
            Self::UnsupportedBar => b"unsupported_bar",
            Self::InvalidBar => b"invalid_bar",
            Self::MmioMapFailed => b"mmio_map_failed",
            Self::ControllerTimeout => b"controller_timeout",
            Self::LegacyHandoffTimeout => b"legacy_handoff_timeout",
            Self::ControllerNotReady => b"controller_not_ready",
            Self::UnsupportedController => b"unsupported_controller",
            Self::UnsupportedScratchpads => b"scratchpads_unsupported",
            Self::NoDevice => b"no_device",
            Self::UnsupportedSpeed => b"unsupported_speed",
            Self::PortResetTimeout => b"port_reset_timeout",
            Self::NoSlots => b"no_slots",
            Self::CommandTimeout => b"command_timeout",
            Self::CommandFailed(_) => b"command_failed",
            Self::TransferTimeout => b"transfer_timeout",
            Self::TransferFailed(_) => b"transfer_failed",
            Self::MalformedDescriptor => b"malformed_descriptor",
            Self::NoBootKeyboard => b"no_boot_keyboard",
            Self::UnsupportedEndpoint => b"unsupported_endpoint",
            Self::DmaAddressOutOfRange => b"dma_address_out_of_range",
            Self::AlreadyInitialized => b"already_initialized",
            Self::UnsupportedDeviceClass => b"unsupported_device_class",
            Self::MassStorageUnavailable => b"mass_storage_unavailable",
            Self::MassStorageDescriptor => b"mass_storage_descriptor",
            Self::MassStorageBot(_) => b"mass_storage_bot_error",
            Self::MassStorageTransferLength => b"mass_storage_transfer_length",
            Self::MassStorageCommandFailed => b"mass_storage_command_failed",
            Self::MassStorageRecoveryFailed => b"mass_storage_recovery_failed",
            Self::MassStorageInvalidRead => b"mass_storage_invalid_read",
            Self::MassStorageStall => b"mass_storage_stall",
            Self::DeviceDisconnected => b"device_disconnected",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterruptError {
    NotInitialized,
    InvalidVector,
    AlreadyEnabled,
    MsiUnavailable,
    PciConfig,
    ReadbackMismatch,
    ControllerReadback,
}

impl InterruptError {
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::NotInitialized => b"controller_not_ready",
            Self::InvalidVector => b"invalid_vector",
            Self::AlreadyEnabled => b"already_enabled",
            Self::MsiUnavailable => b"msi_unavailable",
            Self::PciConfig => b"pci_config",
            Self::ReadbackMismatch => b"msi_readback_mismatch",
            Self::ControllerReadback => b"xhci_interrupt_readback",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MsiInfo {
    pub vector: u8,
    pub destination_apic_id: u8,
    pub address: u64,
    pub data: u16,
    pub multiple_message_enable: u8,
    pub intx_disabled: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InterruptStats {
    pub enabled: bool,
    pub handlers: u32,
    pub events: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceInfo {
    pub pci: PciAddress,
    pub port: u8,
    pub slot: u8,
    pub endpoint: u8,
    pub max_packet_size: u16,
    pub is_mass_storage: bool,
    pub interface_number: u8,
    pub bulk_in_endpoint: u8,
    pub bulk_out_endpoint: u8,
    pub sector_count: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DisconnectReport {
    pub port: u8,
    pub halted: bool,
    pub bus_master_disabled: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconnectReport {
    pub port: u8,
    pub slot: u8,
    pub endpoint: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconnectIssue {
    pub port: u8,
    pub reason: &'static [u8],
}

#[derive(Clone, Copy)]
struct ReconnectContext {
    device: PciDevice,
    port: u8,
    port_count: u8,
    operational: u64,
    gate: ReconnectGate,
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct Trb {
    parameter: u64,
    status: u32,
    control: u32,
}

const ZERO_TRB: Trb = Trb {
    parameter: 0,
    status: 0,
    control: 0,
};

#[repr(C, align(64))]
struct AlignedU64<const N: usize>([u64; N]);

#[repr(C, align(64))]
struct AlignedTrbs<const N: usize>([Trb; N]);

#[repr(C, align(64))]
struct AlignedBytes<const N: usize>([u8; N]);

#[repr(C, align(4096))]
struct PageBytes<const N: usize>([u8; N]);

#[repr(C, align(4096))]
struct DmaArena {
    dcbaa: AlignedU64<256>,
    command_ring: AlignedTrbs<COMMAND_TRB_COUNT>,
    event_ring: AlignedTrbs<EVENT_TRB_COUNT>,
    erst: AlignedU64<2>,
    input_context: AlignedBytes<4096>,
    output_context: AlignedBytes<4096>,
    ep0_ring: AlignedTrbs<TRANSFER_TRB_COUNT>,
    interrupt_ring: AlignedTrbs<TRANSFER_TRB_COUNT>,
    bulk_in_ring: AlignedTrbs<TRANSFER_TRB_COUNT>,
    bulk_out_ring: AlignedTrbs<TRANSFER_TRB_COUNT>,
    control_buffer: PageBytes<CONTROL_BUFFER_BYTES>,
    report_buffer: AlignedBytes<8>,
    cbw_buffer: AlignedBytes<{ usb_msc::CBW_BYTES }>,
    csw_buffer: AlignedBytes<{ usb_msc::CSW_BYTES }>,
    data_buffer: AlignedBytes<{ usb_msc::SECTOR_SIZE }>,
}

static mut DMA: DmaArena = DmaArena {
    dcbaa: AlignedU64([0; 256]),
    command_ring: AlignedTrbs([ZERO_TRB; COMMAND_TRB_COUNT]),
    event_ring: AlignedTrbs([ZERO_TRB; EVENT_TRB_COUNT]),
    erst: AlignedU64([0; 2]),
    input_context: AlignedBytes([0; 4096]),
    output_context: AlignedBytes([0; 4096]),
    ep0_ring: AlignedTrbs([ZERO_TRB; TRANSFER_TRB_COUNT]),
    interrupt_ring: AlignedTrbs([ZERO_TRB; TRANSFER_TRB_COUNT]),
    bulk_in_ring: AlignedTrbs([ZERO_TRB; TRANSFER_TRB_COUNT]),
    bulk_out_ring: AlignedTrbs([ZERO_TRB; TRANSFER_TRB_COUNT]),
    control_buffer: PageBytes([0; CONTROL_BUFFER_BYTES]),
    report_buffer: AlignedBytes([0; 8]),
    cbw_buffer: AlignedBytes([0; usb_msc::CBW_BYTES]),
    csw_buffer: AlignedBytes([0; usb_msc::CSW_BYTES]),
    data_buffer: AlignedBytes([0; usb_msc::SECTOR_SIZE]),
};

#[derive(Clone, Copy)]
struct RingCursor {
    index: usize,
    cycle: bool,
}

impl RingCursor {
    const fn new() -> Self {
        Self {
            index: 0,
            cycle: true,
        }
    }
}

struct Driver {
    device: PciDevice,
    pci: PciAddress,
    bar_base: u64,
    operational: u64,
    runtime: u64,
    doorbells: u64,
    bar_size: u32,
    original_command: u16,
    port_count: u8,
    port: u8,
    connection: DeviceConnection,
    speed: u8,
    slot: u8,
    endpoint: u8,
    mode: DeviceMode,
    interface_number: u8,
    bulk_in_endpoint: u8,
    bulk_out_endpoint: u8,
    bulk_in_packet_size: u16,
    bulk_out_packet_size: u16,
    sector_count: u32,
    bot_tag: u32,
    bot_command_count: u32,
    max_packet_size: u16,
    event_index: usize,
    event_cycle: bool,
    command_cursor: RingCursor,
    ep0_cursor: RingCursor,
    interrupt_cursor: RingCursor,
    bulk_in_cursor: RingCursor,
    bulk_out_cursor: RingCursor,
    decoder: BootKeyboardDecoder,
    transfer_timeout_injected: bool,
    msi_enabled: bool,
    msi_interrupts: u32,
    msi_events: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DeviceMode {
    Keyboard,
    MassStorage,
}

static mut DRIVER: MaybeUninit<Driver> = MaybeUninit::uninit();
static mut DRIVER_READY: bool = false;
static mut DISCONNECT_REPORT: Option<DisconnectReport> = None;
static mut RECONNECT_REPORT: Option<ReconnectReport> = None;
static mut RECONNECT_ISSUE: Option<ReconnectIssue> = None;
static mut RECONNECT: Option<ReconnectContext> = None;
static mut MMIO_MAPPER: Option<fn(u64, u32) -> bool> = None;

#[derive(Clone, Copy)]
enum MassStorageProbeStatus {
    Unknown,
    Identified,
    Ready(u32),
    Failed(Error),
}

static mut MASS_STORAGE_PROBE: MassStorageProbeStatus = MassStorageProbeStatus::Unknown;

/// Enumerate PCI functions and initialize at most one directly attached boot keyboard.
/// `map_mmio` must install a supervisor-only, uncached identity mapping for the BAR.
pub unsafe fn discover_and_initialize(
    map_mmio: fn(u64, u32) -> bool,
) -> Result<Option<DeviceInfo>, Error> {
    if unsafe { addr_of!(DRIVER_READY).read() } {
        return Err(Error::AlreadyInitialized);
    }
    unsafe { addr_of_mut!(MASS_STORAGE_PROBE).write(MassStorageProbeStatus::Unknown) };
    let mut selected = None;
    pci::enumerate(
        |address, register| unsafe { pci::read_config(address, register).unwrap_or(u32::MAX) },
        |device| {
            if selected.is_none() && device.class_code == XHCI_CLASS_CODE {
                selected = Some(device);
            }
        },
    );
    let Some(device) = selected else {
        return Ok(None);
    };
    let driver = match unsafe { initialize_device(device, map_mmio, true) } {
        Ok(driver) => driver,
        Err(error) => {
            if matches!(
                unsafe { addr_of!(MASS_STORAGE_PROBE).read() },
                MassStorageProbeStatus::Identified
            ) {
                unsafe {
                    addr_of_mut!(MASS_STORAGE_PROBE).write(MassStorageProbeStatus::Failed(error))
                };
            }
            return Err(error);
        }
    };
    if driver.mode == DeviceMode::MassStorage {
        unsafe {
            addr_of_mut!(MASS_STORAGE_PROBE)
                .write(MassStorageProbeStatus::Ready(driver.sector_count));
        }
    }
    let info = DeviceInfo {
        pci: driver.pci,
        port: driver.port,
        slot: driver.slot,
        endpoint: driver.endpoint,
        max_packet_size: driver.max_packet_size,
        is_mass_storage: driver.mode == DeviceMode::MassStorage,
        interface_number: driver.interface_number,
        bulk_in_endpoint: driver.bulk_in_endpoint,
        bulk_out_endpoint: driver.bulk_out_endpoint,
        sector_count: driver.sector_count,
    };
    unsafe {
        addr_of_mut!(DRIVER).write(MaybeUninit::new(driver));
        addr_of_mut!(DRIVER_READY).write(true);
        addr_of_mut!(MMIO_MAPPER).write(Some(map_mmio));
    }
    Ok(Some(info))
}

pub fn is_initialized() -> bool {
    unsafe { addr_of!(DRIVER_READY).read() }
}

pub fn take_disconnect_report() -> Option<DisconnectReport> {
    let report = unsafe { addr_of!(DISCONNECT_REPORT).read() };
    unsafe { addr_of_mut!(DISCONNECT_REPORT).write(None) };
    report
}

pub fn take_reconnect_report() -> Option<ReconnectReport> {
    let report = unsafe { addr_of!(RECONNECT_REPORT).read() };
    unsafe { addr_of_mut!(RECONNECT_REPORT).write(None) };
    report
}

pub fn take_reconnect_issue() -> Option<ReconnectIssue> {
    let issue = unsafe { addr_of!(RECONNECT_ISSUE).read() };
    unsafe { addr_of_mut!(RECONNECT_ISSUE).write(None) };
    issue
}

pub fn keyboard_ready() -> bool {
    if !unsafe { addr_of!(DRIVER_READY).read() } {
        return false;
    }
    let Some(driver) = (unsafe { addr_of!(DRIVER).cast::<Driver>().as_ref() }) else {
        return false;
    };
    driver.mode == DeviceMode::Keyboard
}

pub fn bot_command_count() -> u32 {
    if !unsafe { addr_of!(DRIVER_READY).read() } {
        return 0;
    }
    let Some(driver) = (unsafe { addr_of!(DRIVER).cast::<Driver>().as_ref() }) else {
        return 0;
    };
    if driver.mode == DeviceMode::MassStorage {
        driver.bot_command_count
    } else {
        0
    }
}

pub fn mass_storage_status() -> Result<Option<u32>, Error> {
    match unsafe { addr_of!(MASS_STORAGE_PROBE).read() } {
        MassStorageProbeStatus::Unknown => Ok(None),
        MassStorageProbeStatus::Identified => Err(Error::MassStorageUnavailable),
        MassStorageProbeStatus::Ready(sectors) => Ok(Some(sectors)),
        MassStorageProbeStatus::Failed(error) => Err(error),
    }
}

pub fn mass_storage_sector_count() -> Option<u32> {
    if !unsafe { addr_of!(DRIVER_READY).read() } {
        return None;
    }
    let Some(driver) = (unsafe { addr_of!(DRIVER).cast::<Driver>().as_ref() }) else {
        return None;
    };
    if driver.mode == DeviceMode::MassStorage {
        Some(driver.sector_count)
    } else {
        None
    }
}

pub fn read_sector(lba: u32, sector: &mut [u8; usb_msc::SECTOR_SIZE]) -> Result<(), Error> {
    read_sectors(lba, sector)
}

/// Reads an integral number of 512-byte blocks. An empty buffer succeeds without I/O.
pub fn read_sectors(lba: u32, buffer: &mut [u8]) -> Result<(), Error> {
    if buffer.len() % usb_msc::SECTOR_SIZE != 0 {
        return Err(Error::MassStorageInvalidRead);
    }
    if !unsafe { addr_of!(DRIVER_READY).read() } {
        return Err(Error::MassStorageUnavailable);
    }
    let Some(driver) = (unsafe { addr_of_mut!(DRIVER).cast::<Driver>().as_mut() }) else {
        return Err(Error::MassStorageUnavailable);
    };
    if driver.mode != DeviceMode::MassStorage {
        return Err(Error::MassStorageUnavailable);
    }
    let blocks = buffer.len() / usb_msc::SECTOR_SIZE;
    if blocks == 0 {
        return Ok(());
    }
    let blocks_u32 = u32::try_from(blocks).map_err(|_| Error::MassStorageInvalidRead)?;
    if lba
        .checked_add(blocks_u32)
        .filter(|end| *end <= driver.sector_count)
        .is_none()
    {
        return Err(Error::MassStorageInvalidRead);
    }
    for (index, output) in buffer.chunks_exact_mut(usb_msc::SECTOR_SIZE).enumerate() {
        let block_lba = lba
            .checked_add(index as u32)
            .ok_or(Error::MassStorageInvalidRead)?;
        read_one_sector(driver, block_lba, output)?;
    }
    Ok(())
}

/// Configure PCI MSI first, then enable the primary xHCI interrupter.
/// The caller must have installed this vector and initialized the local APIC.
pub fn enable_msi(vector: u8, destination_apic_id: u8) -> Result<MsiInfo, InterruptError> {
    if vector < 0x10 || vector == 0xff {
        return Err(InterruptError::InvalidVector);
    }
    if !is_initialized() {
        return Err(InterruptError::NotInitialized);
    }
    let Some(driver) = (unsafe { addr_of_mut!(DRIVER).cast::<Driver>().as_mut() }) else {
        return Err(InterruptError::NotInitialized);
    };
    if driver.mode != DeviceMode::Keyboard {
        return Err(InterruptError::MsiUnavailable);
    }
    if driver.msi_enabled {
        return Err(InterruptError::AlreadyEnabled);
    }
    let message = pci::MsiMessage::xapic_fixed(destination_apic_id, vector)
        .ok_or(InterruptError::InvalidVector)?;
    let capability =
        unsafe { pci::configure_single_msi(driver.pci, message) }.map_err(|error| {
            if error == pci::ConfigError::MsiCapabilityNotFound {
                InterruptError::MsiUnavailable
            } else {
                InterruptError::PciConfig
            }
        })?;
    let info = match unsafe { read_msi_readback(driver.pci, capability, message) } {
        Ok(info) => info,
        Err(error) => {
            let _ = unsafe { pci::disable_message_signaled_interrupts(driver.pci) };
            return Err(error);
        }
    };

    // Keep one Event Ring consumer: after this point TTY polling is disabled
    // and the installed vector owns all steady-state Event Ring events.
    driver.msi_enabled = true;
    let iman = mmio_read32(driver.runtime, RT_IMAN);
    unsafe { write_mmio32(driver.runtime, RT_IMAN, (iman & !IMAN_IP) | IMAN_IE) };
    fence(Ordering::SeqCst);
    let command = mmio_read32(driver.operational, OP_USBCMD);
    unsafe { write_mmio32(driver.operational, OP_USBCMD, command | USBCMD_INTE) };
    let iman_readback = mmio_read32(driver.runtime, RT_IMAN);
    let command_readback = mmio_read32(driver.operational, OP_USBCMD);
    if iman_readback & IMAN_IE == 0 || command_readback & USBCMD_INTE == 0 {
        unsafe {
            write_mmio32(
                driver.runtime,
                RT_IMAN,
                iman_readback & !(IMAN_IP | IMAN_IE),
            );
            write_mmio32(
                driver.operational,
                OP_USBCMD,
                command_readback & !USBCMD_INTE,
            );
        }
        driver.msi_enabled = false;
        let _ = unsafe { pci::disable_message_signaled_interrupts(driver.pci) };
        return Err(InterruptError::ControllerReadback);
    }
    Ok(info)
}

unsafe fn read_msi_readback(
    address: PciAddress,
    capability: pci::MsiCapability,
    expected: pci::MsiMessage,
) -> Result<MsiInfo, InterruptError> {
    let header = unsafe { pci::read_config(address, capability.offset) }
        .map_err(|_| InterruptError::PciConfig)?;
    if header as u8 != 0x05 {
        return Err(InterruptError::ReadbackMismatch);
    }
    let control = (header >> 16) as u16;
    let low_offset = capability
        .offset
        .checked_add(4)
        .ok_or(InterruptError::ReadbackMismatch)?;
    let data_offset = capability
        .offset
        .checked_add(if capability.is_64_bit { 0x0c } else { 0x08 })
        .ok_or(InterruptError::ReadbackMismatch)?;
    let low =
        unsafe { pci::read_config(address, low_offset) }.map_err(|_| InterruptError::PciConfig)?;
    let high = if capability.is_64_bit {
        let offset = capability
            .offset
            .checked_add(8)
            .ok_or(InterruptError::ReadbackMismatch)?;
        unsafe { pci::read_config(address, offset) }.map_err(|_| InterruptError::PciConfig)?
    } else {
        0
    };
    let data = unsafe { pci::read_config(address, data_offset) }
        .map_err(|_| InterruptError::PciConfig)? as u16;
    let command = unsafe { pci::read_config(address, PCI_COMMAND) }
        .map_err(|_| InterruptError::PciConfig)? as u16;
    let actual_address = ((high as u64) << 32) | low as u64;
    let multiple_message_enable = ((control >> 4) & 0x7) as u8;
    let intx_disabled = command & PCI_COMMAND_INTX_DISABLE != 0;
    if control & 1 == 0
        || multiple_message_enable != 0
        || actual_address != expected.address
        || data != expected.vector as u16
        || !intx_disabled
    {
        return Err(InterruptError::ReadbackMismatch);
    }
    Ok(MsiInfo {
        vector: expected.vector,
        destination_apic_id: ((actual_address >> 12) & 0xff) as u8,
        address: actual_address,
        data,
        multiple_message_enable,
        intx_disabled,
    })
}

pub fn interrupt_stats() -> InterruptStats {
    if !is_initialized() {
        return InterruptStats {
            enabled: false,
            handlers: 0,
            events: 0,
        };
    }
    let Some(driver) = (unsafe { addr_of!(DRIVER).cast::<Driver>().as_ref() }) else {
        return InterruptStats {
            enabled: false,
            handlers: 0,
            events: 0,
        };
    };
    InterruptStats {
        enabled: driver.msi_enabled,
        handlers: driver.msi_interrupts,
        events: driver.msi_events,
    }
}

/// Poll one xHCI event and append newly pressed keyboard bytes to `output`.
pub fn poll(output: &mut [u8]) -> usize {
    if output.is_empty() {
        return 0;
    }
    if !unsafe { addr_of!(DRIVER_READY).read() } {
        poll_reconnect();
        return 0;
    }
    let Some(driver) = (unsafe { addr_of_mut!(DRIVER).cast::<Driver>().as_mut() }) else {
        return 0;
    };
    if driver.mode != DeviceMode::Keyboard || driver.msi_enabled {
        return 0;
    }
    if ensure_device_connected(driver).is_err() {
        return 0;
    }
    consume_events(driver, output, true).0
}

fn poll_reconnect() {
    let Some(mut context) = (unsafe { addr_of!(RECONNECT).read() }) else {
        return;
    };
    if !context.gate.begin_scan() {
        unsafe { addr_of_mut!(RECONNECT).write(Some(context)) };
        return;
    }
    if let Some(reason) = controller_dma_unsafe_reason(context.device.address, context.operational)
    {
        record_reconnect_issue(context.port, reason);
        context.gate.block();
        unsafe { addr_of_mut!(RECONNECT).write(Some(context)) };
        return;
    }

    let topology = match scan_root_ports(context.operational, context.port_count) {
        Ok(topology) => topology,
        Err(()) => {
            record_reconnect_issue(context.port, b"port_register_unavailable");
            context.gate.block();
            unsafe { addr_of_mut!(RECONNECT).write(Some(context)) };
            return;
        }
    };
    if !topology.is_single(context.port) {
        context.gate.defer_scan();
        unsafe { addr_of_mut!(RECONNECT).write(Some(context)) };
        return;
    }
    if let Some(reason) = controller_dma_unsafe_reason(context.device.address, context.operational)
    {
        record_reconnect_issue(context.port, reason);
        context.gate.block();
        unsafe { addr_of_mut!(RECONNECT).write(Some(context)) };
        return;
    }
    let Some(map_mmio) = (unsafe { addr_of!(MMIO_MAPPER).read() }) else {
        record_reconnect_issue(context.port, b"mmio_mapper_unavailable");
        context.gate.block();
        unsafe { addr_of_mut!(RECONNECT).write(Some(context)) };
        return;
    };

    unsafe { addr_of_mut!(MASS_STORAGE_PROBE).write(MassStorageProbeStatus::Unknown) };
    match unsafe { initialize_device(context.device, map_mmio, false) } {
        Ok(driver) if driver.mode == DeviceMode::Keyboard && driver.port == context.port => {
            let topology = scan_root_ports(context.operational, context.port_count);
            if !matches!(topology, Ok(topology) if topology.is_single(context.port)) {
                record_reconnect_issue(context.port, b"topology_recheck_failed");
                let mut driver = driver;
                let _ = stop_driver(&mut driver, Error::UnsupportedDeviceClass);
                return;
            }
            let report = ReconnectReport {
                port: driver.port,
                slot: driver.slot,
                endpoint: driver.endpoint,
            };
            unsafe {
                addr_of_mut!(DRIVER).write(MaybeUninit::new(driver));
                addr_of_mut!(DRIVER_READY).write(true);
                addr_of_mut!(RECONNECT).write(None);
                addr_of_mut!(RECONNECT_REPORT).write(Some(report));
                addr_of_mut!(RECONNECT_ISSUE).write(None);
            }
        }
        Ok(mut driver) => {
            record_reconnect_issue(context.port, Error::UnsupportedDeviceClass.name());
            let status = stop_driver(&mut driver, Error::UnsupportedDeviceClass);
            if controller_dma_unsafe_reason(context.device.address, context.operational).is_none()
                && status.halted
                && status.bus_master_disabled
            {
                context.gate.defer_scan();
            } else {
                if let Some(reason) =
                    controller_dma_unsafe_reason(context.device.address, context.operational)
                {
                    record_reconnect_issue(context.port, reason);
                }
                context.gate.block();
            }
            unsafe { addr_of_mut!(RECONNECT).write(Some(context)) };
        }
        Err(error) => {
            record_reconnect_issue(context.port, error.name());
            if controller_dma_unsafe_reason(context.device.address, context.operational).is_none() {
                context.gate.defer_scan();
            } else {
                if let Some(reason) =
                    controller_dma_unsafe_reason(context.device.address, context.operational)
                {
                    record_reconnect_issue(context.port, reason);
                }
                context.gate.block();
            }
            unsafe { addr_of_mut!(RECONNECT).write(Some(context)) };
        }
    }
}

fn scan_root_ports(operational: u64, port_count: u8) -> Result<RootPortTopology, ()> {
    let mut topology = RootPortTopology::empty();
    for port in 1..=port_count {
        let offset = OP_PORTSC_BASE + (port as u32 - 1) * OP_PORTSC_STRIDE;
        let portsc = mmio_read32(operational, offset);
        if portsc == u32::MAX {
            return Err(());
        }
        if portsc & PORTSC_CCS != 0 {
            topology.observe_connected(port);
        }
    }
    Ok(topology)
}

fn record_reconnect_issue(port: u8, reason: &'static [u8]) {
    unsafe {
        if addr_of!(RECONNECT_ISSUE).read().is_none() {
            addr_of_mut!(RECONNECT_ISSUE).write(Some(ReconnectIssue { port, reason }));
        }
    }
}

fn controller_dma_unsafe_reason(address: PciAddress, operational: u64) -> Option<&'static [u8]> {
    let Ok(command) = (unsafe { pci::read_config(address, PCI_COMMAND) }) else {
        return Some(b"pci_command_read_failed");
    };
    if command as u16 & PCI_COMMAND_BUS_MASTER != 0 {
        return Some(b"pci_bus_master_enabled");
    }
    if command as u16 & PCI_COMMAND_MEMORY == 0 {
        return Some(b"pci_memory_decode_disabled");
    }
    let status = mmio_read32(operational, OP_USBSTS);
    if status == u32::MAX {
        return Some(b"usb_status_unavailable");
    }
    if status & USBSTS_HCH == 0 {
        return Some(b"controller_not_halted");
    }
    let command = mmio_read32(operational, OP_USBCMD);
    if command == u32::MAX {
        return Some(b"usb_command_unavailable");
    }
    if command & USBCMD_RUN != 0 {
        return Some(b"controller_run_bit_set");
    }
    None
}

/// Handle one xHCI MSI and drain the primary Event Ring into `output`.
pub fn handle_interrupt(output: &mut [u8]) -> usize {
    if !unsafe { addr_of!(DRIVER_READY).read() } || output.is_empty() {
        return 0;
    }
    let Some(driver) = (unsafe { addr_of_mut!(DRIVER).cast::<Driver>().as_mut() }) else {
        return 0;
    };
    if driver.mode != DeviceMode::Keyboard || !driver.msi_enabled {
        return 0;
    }
    if ensure_device_connected(driver).is_err() {
        return 0;
    }
    driver.msi_interrupts = driver.msi_interrupts.saturating_add(1);
    let status = mmio_read32(driver.operational, OP_USBSTS);
    if status & USBSTS_EINT != 0 {
        unsafe { write_mmio32(driver.operational, OP_USBSTS, USBSTS_EINT) };
    }
    let iman = mmio_read32(driver.runtime, RT_IMAN);
    if iman & IMAN_IP != 0 {
        unsafe { write_mmio32(driver.runtime, RT_IMAN, IMAN_IP | (iman & IMAN_IE)) };
    }
    if status & USBSTS_HSE != 0 {
        stop_driver(driver, Error::ControllerNotReady);
        return 0;
    }
    let (written, events) = consume_events(driver, output, false);
    driver.msi_events = driver.msi_events.saturating_add(events as u32);
    written
}

fn consume_events(
    driver: &mut Driver,
    output: &mut [u8],
    stop_after_transfer: bool,
) -> (usize, usize) {
    let mut written = 0usize;
    let mut events = 0usize;
    while events < EVENT_TRB_COUNT && written < output.len() {
        let Some(event) = (unsafe { take_event(driver) }) else {
            break;
        };
        events += 1;
        let trb_type = (event.control >> TRB_TYPE_SHIFT) & 0x3f;
        if trb_type == TRB_TYPE_HOST_CONTROLLER_EVENT {
            stop_driver(driver, Error::ControllerNotReady);
            break;
        }
        if trb_type == TRB_TYPE_PORT_STATUS_EVENT {
            if handle_port_status_event(driver, event) {
                break;
            }
            continue;
        }
        if trb_type != TRB_TYPE_TRANSFER_EVENT
            || ((event.control >> 24) & 0xff) as u8 != driver.slot
            || ((event.control >> 16) & 0x1f) as u8 != driver.endpoint
        {
            continue;
        }
        let completion = (event.status >> 24) as u8;
        let residual = (event.status & 0x00ff_ffff) as usize;
        if (completion == COMPLETION_SUCCESS || completion == COMPLETION_SHORT_PACKET)
            && residual <= 8
        {
            let transferred = 8 - residual;
            if transferred == 8 {
                let mut report = [0u8; 8];
                let report_ptr = unsafe { addr_of!(DMA.report_buffer.0).cast::<u8>() };
                fence(Ordering::Acquire);
                for (index, byte) in report.iter_mut().enumerate() {
                    *byte = unsafe { read_volatile(report_ptr.add(index)) };
                }
                written += driver.decoder.feed(&report, &mut output[written..]);
            }
        } else {
            stop_driver(driver, Error::TransferFailed(completion));
            break;
        }
        if let Err(error) = unsafe { queue_interrupt_transfer(driver) } {
            if driver.connection.can_submit_io() {
                stop_driver(driver, error);
            }
            break;
        }
        // Only one interrupt-IN request is outstanding at a time. The next
        // request is posted immediately after consuming this completion.
        if stop_after_transfer {
            break;
        }
    }
    (written, events)
}

unsafe fn initialize_device(
    device: PciDevice,
    map_mmio: fn(u64, u32) -> bool,
    allow_mass_storage: bool,
) -> Result<Driver, Error> {
    let (bar_base, bar_size, original_command) = unsafe { probe_bar0(device.address)? };
    if !map_mmio(bar_base, bar_size) {
        return Err(Error::MmioMapFailed);
    }
    if unsafe { pci::disable_message_signaled_interrupts(device.address) }.is_err() {
        return Err(Error::PciConfig);
    }
    let enabled_command =
        original_command | PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER | PCI_COMMAND_INTX_DISABLE;
    restore_command(device.address, enabled_command);
    let command_readback = match unsafe { pci::read_config(device.address, PCI_COMMAND) } {
        Ok(value) => value as u16,
        Err(_) => {
            let _ = unsafe {
                deactivate_controller(device.address, bar_base, bar_size, original_command)
            };
            return Err(Error::PciConfig);
        }
    };
    if command_readback & (PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER | PCI_COMMAND_INTX_DISABLE)
        != (PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER | PCI_COMMAND_INTX_DISABLE)
    {
        let _ =
            unsafe { deactivate_controller(device.address, bar_base, bar_size, original_command) };
        return Err(Error::PciConfig);
    }

    let result =
        unsafe { initialize_mapped_controller(device, bar_base, bar_size, allow_mass_storage) };
    match result {
        Err(error) => {
            unsafe { deactivate_controller(device.address, bar_base, bar_size, original_command) };
            Err(error)
        }
        Ok(mut driver) => {
            driver.original_command = original_command;
            Ok(driver)
        }
    }
}

unsafe fn initialize_mapped_controller(
    device: PciDevice,
    bar_base: u64,
    bar_size: u32,
    allow_mass_storage: bool,
) -> Result<Driver, Error> {
    let pci_address = device.address;
    if !dma_arena_valid() {
        return Err(Error::DmaAddressOutOfRange);
    }
    unsafe { write_bytes(addr_of_mut!(DMA).cast::<u8>(), 0, size_of::<DmaArena>()) };

    let (cap_length, version) = decode_capability_header(mmio_read32(bar_base, CAP_CAPLENGTH));
    let cap_length = cap_length as u32;
    let hcs1 = mmio_read32(bar_base, CAP_HCSPARAMS1);
    let hcs2 = mmio_read32(bar_base, CAP_HCSPARAMS2);
    let hcc1 = mmio_read32(bar_base, CAP_HCCPARAMS1);
    let doorbell_offset = mmio_read32(bar_base, CAP_DBOFF) & !3;
    let runtime_offset = mmio_read32(bar_base, CAP_RTSOFF) & !0x1f;
    let port_count = (hcs1 >> 24) as u8;
    let max_slots = (hcs1 & 0xff) as u8;
    let scratchpads = (((hcs2 >> 21) & 0x1f) << 5) | ((hcs2 >> 27) & 0x1f);
    if cap_length < 0x20
        || version < 0x0090
        || max_slots == 0
        || port_count == 0
        || scratchpads != 0
        || doorbell_offset as u64 + 8 > bar_size as u64
        || runtime_offset as u64 + RT_ERDP as u64 + 8 > bar_size as u64
        || cap_length as u64 + OP_PORTSC_BASE as u64 + port_count as u64 * OP_PORTSC_STRIDE as u64
            > bar_size as u64
    {
        return Err(if scratchpads != 0 {
            Error::UnsupportedScratchpads
        } else {
            Error::UnsupportedController
        });
    }

    unsafe { handoff_legacy_ownership(bar_base, hcc1)? };
    let operational = bar_base + cap_length as u64;
    let runtime = bar_base + runtime_offset as u64;
    let doorbells = bar_base + doorbell_offset as u64;
    unsafe { stop_and_reset_controller(operational)? };

    let context_size = if hcc1 & (1 << 2) != 0 {
        64usize
    } else {
        32usize
    };
    let dcbaa_address = unsafe { addr_of!(DMA.dcbaa.0) as u64 };
    let command_ring_address = unsafe { addr_of!(DMA.command_ring.0) as u64 };
    let event_ring_address = unsafe { addr_of!(DMA.event_ring.0) as u64 };
    let erst_address = unsafe { addr_of!(DMA.erst.0) as u64 };
    let ep0_ring_address = unsafe { addr_of!(DMA.ep0_ring.0) as u64 };
    let control_buffer_address = unsafe { addr_of!(DMA.control_buffer.0) as u64 };
    let endpoint_ring_address = unsafe { addr_of!(DMA.interrupt_ring.0) as u64 };
    let bulk_in_ring_address = unsafe { addr_of!(DMA.bulk_in_ring.0) as u64 };
    let bulk_out_ring_address = unsafe { addr_of!(DMA.bulk_out_ring.0) as u64 };
    let cbw_address = unsafe { addr_of!(DMA.cbw_buffer.0) as u64 };
    let csw_address = unsafe { addr_of!(DMA.csw_buffer.0) as u64 };
    let data_address = unsafe { addr_of!(DMA.data_buffer.0) as u64 };
    if [
        dcbaa_address,
        command_ring_address,
        event_ring_address,
        erst_address,
        ep0_ring_address,
        control_buffer_address,
        endpoint_ring_address,
        bulk_in_ring_address,
        bulk_out_ring_address,
        cbw_address,
        csw_address,
        data_address,
    ]
    .iter()
    .any(|address| address & 0x3f != 0)
    {
        return Err(Error::DmaAddressOutOfRange);
    }

    unsafe {
        initialize_link_trb(command_ring_address, COMMAND_TRB_COUNT);
        initialize_link_trb(ep0_ring_address, TRANSFER_TRB_COUNT);
        initialize_link_trb(endpoint_ring_address, TRANSFER_TRB_COUNT);
        initialize_link_trb(bulk_in_ring_address, TRANSFER_TRB_COUNT);
        initialize_link_trb(bulk_out_ring_address, TRANSFER_TRB_COUNT);
        let erst = addr_of_mut!(DMA.erst.0).cast::<u64>();
        write_volatile(erst, event_ring_address);
        write_volatile(erst.add(1), EVENT_TRB_COUNT as u64);
        fence(Ordering::Release);
    }

    let mut driver = Driver {
        device,
        pci: pci_address,
        bar_base,
        operational,
        runtime,
        doorbells,
        bar_size,
        original_command: 0,
        port_count,
        port: 0,
        connection: DeviceConnection::connected(),
        speed: 0,
        slot: 0,
        endpoint: 0,
        mode: DeviceMode::Keyboard,
        interface_number: 0,
        bulk_in_endpoint: 0,
        bulk_out_endpoint: 0,
        bulk_in_packet_size: 0,
        bulk_out_packet_size: 0,
        sector_count: 0,
        bot_tag: 1,
        bot_command_count: 0,
        max_packet_size: 0,
        event_index: 0,
        event_cycle: true,
        command_cursor: RingCursor::new(),
        ep0_cursor: RingCursor::new(),
        interrupt_cursor: RingCursor::new(),
        bulk_in_cursor: RingCursor::new(),
        bulk_out_cursor: RingCursor::new(),
        decoder: BootKeyboardDecoder::new(),
        transfer_timeout_injected: false,
        msi_enabled: false,
        msi_interrupts: 0,
        msi_events: 0,
    };

    unsafe {
        write_mmio64(operational, OP_DCBAAP, dcbaa_address);
        write_mmio64(operational, OP_CRCR, command_ring_address | 1);
        write_mmio32(operational, OP_CONFIG, 1);
        write_mmio32(runtime, RT_IMAN, IMAN_IP);
        write_mmio32(runtime, RT_IMOD, 0);
        write_mmio32(runtime, RT_ERSTSZ, 1);
        write_mmio64(runtime, RT_ERSTBA, erst_address);
        write_mmio64(runtime, RT_ERDP, event_ring_address | ERDP_EHB);
        let command = mmio_read32(operational, OP_USBCMD) & !USBCMD_INTE;
        write_mmio32(operational, OP_USBCMD, command | USBCMD_RUN);
    }
    let mut running = false;
    for _ in 0..REGISTER_SPIN_LIMIT {
        let status = mmio_read32(operational, OP_USBSTS);
        if status & USBSTS_HSE != 0 {
            return Err(Error::ControllerNotReady);
        }
        if status & USBSTS_HCH == 0 && status & USBSTS_CNR == 0 {
            running = true;
            break;
        }
        core::hint::spin_loop();
    }
    if !running {
        return Err(Error::ControllerTimeout);
    }

    let (port, speed) = unsafe { find_and_reset_keyboard_port(operational, port_count)? };
    driver.port = port;
    driver.speed = speed;
    let initial_max_packet = match speed {
        1 | 2 => 8,
        3 => 64,
        _ => return Err(Error::UnsupportedSpeed),
    };
    driver.max_packet_size = initial_max_packet;

    let slot = unsafe { issue_command(&mut driver, 0, 0, TRB_TYPE_ENABLE_SLOT, 0)? };
    if slot == 0 || slot > max_slots {
        return Err(Error::NoSlots);
    }
    driver.slot = slot;

    let output_context_address = unsafe { addr_of!(DMA.output_context.0) as u64 };
    let input_context_address = unsafe { addr_of!(DMA.input_context.0) as u64 };
    let dcbaa = unsafe { addr_of_mut!(DMA.dcbaa.0).cast::<u64>() };
    unsafe { write_volatile(dcbaa.add(slot as usize), output_context_address) };
    unsafe {
        initialize_address_context(
            input_context_address,
            context_size,
            port,
            speed,
            initial_max_packet,
            ep0_ring_address,
        );
        fence(Ordering::Release);
        issue_command(
            &mut driver,
            input_context_address,
            0,
            TRB_TYPE_ADDRESS_DEVICE,
            slot,
        )?;
    }

    let first_descriptor =
        unsafe { control_transfer(&mut driver, SetupPacket::get_descriptor(0x0100, 0, 8))? };
    if first_descriptor < 8 {
        return Err(Error::MalformedDescriptor);
    }
    let control_buffer = unsafe { addr_of_mut!(DMA.control_buffer.0).cast::<u8>() };
    let reported_max_packet = unsafe { read_volatile(control_buffer.add(7)) } as u16;
    if !matches!(reported_max_packet, 8 | 16 | 32 | 64) {
        return Err(Error::UnsupportedEndpoint);
    }
    if reported_max_packet != initial_max_packet {
        unsafe {
            update_ep0_max_packet(
                &mut driver,
                context_size,
                input_context_address,
                output_context_address,
                reported_max_packet,
            )?;
        }
        driver.max_packet_size = reported_max_packet;
    }

    let full_device_descriptor =
        unsafe { control_transfer(&mut driver, SetupPacket::get_descriptor(0x0100, 0, 18))? };
    if full_device_descriptor < 18
        || unsafe { read_volatile(control_buffer) } < 18
        || unsafe { read_volatile(control_buffer.add(1)) } != 1
    {
        return Err(Error::MalformedDescriptor);
    }

    let config_header_len =
        unsafe { control_transfer(&mut driver, SetupPacket::get_descriptor(0x0200, 0, 9))? };
    if config_header_len < 9 {
        return Err(Error::MalformedDescriptor);
    }
    let total_length = unsafe {
        u16::from_le_bytes([
            read_volatile(control_buffer.add(2)),
            read_volatile(control_buffer.add(3)),
        ]) as usize
    };
    if !(9..=MAX_DESCRIPTOR_BYTES).contains(&total_length) {
        return Err(Error::MalformedDescriptor);
    }
    let config_length = unsafe {
        control_transfer(
            &mut driver,
            SetupPacket::get_descriptor(0x0200, 0, total_length as u16),
        )?
    };
    if config_length < total_length {
        return Err(Error::MalformedDescriptor);
    }
    fence(Ordering::Acquire);
    let descriptor_bytes = unsafe { core::slice::from_raw_parts(control_buffer, total_length) };
    match usb_hid::find_boot_keyboard(descriptor_bytes) {
        Ok(keyboard) => {
            // Preserve the original HID Boot Keyboard control and MSI path verbatim.
            unsafe {
                control_transfer(
                    &mut driver,
                    SetupPacket::no_data(0x00, 9, keyboard.configuration_value as u16, 0),
                )?;
                control_transfer(
                    &mut driver,
                    SetupPacket::no_data(0x21, 0x0b, 0, keyboard.interface_number as u16),
                )?;
                control_transfer(
                    &mut driver,
                    SetupPacket::no_data(0x21, 0x0a, 0, keyboard.interface_number as u16),
                )?;
                configure_interrupt_endpoint(
                    &mut driver,
                    context_size,
                    input_context_address,
                    output_context_address,
                    endpoint_ring_address,
                    keyboard,
                )?;
                driver.endpoint = ((keyboard.endpoint_address & 0x0f) * 2)
                    | u8::from(keyboard.endpoint_address & 0x80 != 0);
                if driver.endpoint == 0 || driver.endpoint > 31 {
                    return Err(Error::UnsupportedEndpoint);
                }
                driver.interface_number = keyboard.interface_number;
                queue_interrupt_transfer(&mut driver)?;
            }
        }
        Err(DescriptorError::NoBootKeyboard) => {
            if !allow_mass_storage && configuration_has_mass_storage_class(descriptor_bytes) {
                return Err(Error::UnsupportedDeviceClass);
            }
            let endpoints = match usb_msc::find_bot_endpoints(descriptor_bytes, speed) {
                Ok(endpoints) => endpoints,
                Err(usb_msc::DescriptorError::NoBotInterface)
                    if !configuration_has_mass_storage_class(descriptor_bytes) =>
                {
                    return Err(
                        if configuration_has_interface_class(descriptor_bytes, 0x03) {
                            Error::NoBootKeyboard
                        } else {
                            Error::UnsupportedDeviceClass
                        },
                    );
                }
                Err(error) => {
                    if configuration_has_mass_storage_class(descriptor_bytes) {
                        unsafe {
                            addr_of_mut!(MASS_STORAGE_PROBE)
                                .write(MassStorageProbeStatus::Identified)
                        };
                        return Err(Error::MassStorageDescriptor);
                    }
                    return Err(match error {
                        usb_msc::DescriptorError::Malformed => Error::MalformedDescriptor,
                        usb_msc::DescriptorError::Unsupported
                        | usb_msc::DescriptorError::NoBotInterface => Error::NoBootKeyboard,
                    });
                }
            };
            unsafe { addr_of_mut!(MASS_STORAGE_PROBE).write(MassStorageProbeStatus::Identified) };
            unsafe {
                control_transfer(
                    &mut driver,
                    SetupPacket::no_data(0x00, 9, endpoints.configuration_value as u16, 0),
                )?;
                control_transfer(
                    &mut driver,
                    SetupPacket::no_data(0x01, 11, 0, endpoints.interface_number as u16),
                )?;
                configure_bulk_endpoints(
                    &mut driver,
                    context_size,
                    input_context_address,
                    output_context_address,
                    endpoints,
                )?;
            }
            driver.mode = DeviceMode::MassStorage;
            driver.interface_number = endpoints.interface_number;
            driver.bulk_in_endpoint = endpoints.bulk_in_address;
            driver.bulk_out_endpoint = endpoints.bulk_out_address;
            driver.bulk_in_packet_size = endpoints.bulk_in_max_packet_size;
            driver.bulk_out_packet_size = endpoints.bulk_out_max_packet_size;
            driver.sector_count = initialize_mass_storage(&mut driver)?;
        }
        Err(_) if configuration_has_mass_storage_class(descriptor_bytes) => {
            unsafe { addr_of_mut!(MASS_STORAGE_PROBE).write(MassStorageProbeStatus::Identified) };
            return Err(Error::MassStorageDescriptor);
        }
        Err(_) => return Err(Error::MalformedDescriptor),
    }
    Ok(driver)
}

#[derive(Clone, Copy)]
struct SetupPacket {
    request_type: u8,
    request: u8,
    value: u16,
    index: u16,
    length: u16,
}

impl SetupPacket {
    const fn no_data(request_type: u8, request: u8, value: u16, index: u16) -> Self {
        Self {
            request_type,
            request,
            value,
            index,
            length: 0,
        }
    }

    const fn get_descriptor(value: u16, index: u16, length: u16) -> Self {
        Self {
            request_type: 0x80,
            request: 6,
            value,
            index,
            length,
        }
    }

    const fn immediate(self) -> u64 {
        self.request_type as u64
            | ((self.request as u64) << 8)
            | ((self.value as u64) << 16)
            | ((self.index as u64) << 32)
            | ((self.length as u64) << 48)
    }
}

unsafe fn control_transfer(driver: &mut Driver, setup: SetupPacket) -> Result<usize, Error> {
    ensure_device_connected(driver)?;
    let ring = unsafe { addr_of_mut!(DMA.ep0_ring.0).cast::<Trb>() };
    let ring_base = ring as u64;
    let transfer_type = if setup.length == 0 {
        0
    } else if setup.request_type & 0x80 != 0 {
        TRB_SETUP_TRT_DATA_IN
    } else {
        TRB_SETUP_TRT_DATA_OUT
    };
    let setup_trb = Trb {
        parameter: setup.immediate(),
        status: 8,
        control: (TRB_TYPE_SETUP_STAGE << TRB_TYPE_SHIFT) | TRB_IDT | TRB_CHAIN | transfer_type,
    };
    unsafe {
        push_ring_trb(
            ring,
            ring_base,
            TRANSFER_TRB_COUNT,
            &mut driver.ep0_cursor,
            setup_trb,
        );
    }
    if setup.length != 0 {
        let data_address = unsafe { addr_of!(DMA.control_buffer.0) as u64 };
        if setup.length as usize > MAX_DESCRIPTOR_BYTES {
            return Err(Error::MalformedDescriptor);
        }
        let data_trb = Trb {
            parameter: data_address,
            status: setup.length as u32,
            control: (TRB_TYPE_DATA_STAGE << TRB_TYPE_SHIFT)
                | TRB_ISP
                | TRB_CHAIN
                | if setup.request_type & 0x80 != 0 {
                    TRB_DIR_IN
                } else {
                    0
                },
        };
        unsafe {
            push_ring_trb(
                ring,
                ring_base,
                TRANSFER_TRB_COUNT,
                &mut driver.ep0_cursor,
                data_trb,
            );
        }
    }
    let status_in = setup.length == 0 || setup.request_type & 0x80 == 0;
    let status_trb = Trb {
        parameter: 0,
        status: 0,
        control: (TRB_TYPE_STATUS_STAGE << TRB_TYPE_SHIFT)
            | TRB_IOC
            | if status_in { TRB_DIR_IN } else { 0 },
    };
    unsafe {
        push_ring_trb(
            ring,
            ring_base,
            TRANSFER_TRB_COUNT,
            &mut driver.ep0_cursor,
            status_trb,
        );
        fence(Ordering::Release);
        ring_doorbell(driver.doorbells, driver.slot, 1);
    }

    let force_timeout = forced_fault() == "transfer_timeout" && !driver.transfer_timeout_injected;
    if force_timeout {
        driver.transfer_timeout_injected = true;
    }
    let event = unsafe { wait_for_transfer_event(driver, 1, force_timeout)? };
    let completion = (event.status >> 24) as u8;
    let residual = (event.status & 0x00ff_ffff) as usize;
    if completion != COMPLETION_SUCCESS && completion != COMPLETION_SHORT_PACKET {
        return Err(Error::TransferFailed(completion));
    }
    if residual > setup.length as usize {
        return Err(Error::MalformedDescriptor);
    }
    Ok(setup.length as usize - residual)
}

unsafe fn wait_for_transfer_event(
    driver: &mut Driver,
    endpoint: u8,
    force_timeout: bool,
) -> Result<Trb, Error> {
    for _ in 0..TRANSFER_SPIN_LIMIT {
        ensure_device_connected(driver)?;
        if let Some(event) = unsafe { take_event(driver) } {
            let trb_type = (event.control >> TRB_TYPE_SHIFT) & 0x3f;
            if trb_type == TRB_TYPE_HOST_CONTROLLER_EVENT {
                stop_driver(driver, Error::ControllerNotReady);
                return Err(Error::ControllerNotReady);
            }
            if trb_type == TRB_TYPE_PORT_STATUS_EVENT {
                if handle_port_status_event(driver, event) {
                    return Err(Error::DeviceDisconnected);
                }
                continue;
            }
            if trb_type == TRB_TYPE_TRANSFER_EVENT
                && ((event.control >> 24) & 0xff) as u8 == driver.slot
                && ((event.control >> 16) & 0x1f) as u8 == endpoint
            {
                if !force_timeout {
                    return Ok(event);
                }
            }
        }
        core::hint::spin_loop();
    }
    Err(Error::TransferTimeout)
}

unsafe fn configure_interrupt_endpoint(
    driver: &mut Driver,
    context_size: usize,
    input_context_address: u64,
    output_context_address: u64,
    transfer_ring_address: u64,
    endpoint: KeyboardEndpoint,
) -> Result<(), Error> {
    let endpoint_id =
        (endpoint.endpoint_address & 0x0f) * 2 | u8::from(endpoint.endpoint_address & 0x80 != 0);
    if endpoint_id == 0
        || endpoint_id > 31
        || endpoint.max_packet_size < 8
        || endpoint.max_packet_size > 64
        || endpoint.interval == 0
    {
        return Err(Error::UnsupportedEndpoint);
    }
    let interval = endpoint_context_interval(driver.speed, endpoint.interval)
        .ok_or(Error::UnsupportedEndpoint)?;
    let input = input_context_address as *mut u8;
    let output = output_context_address as *const u8;
    unsafe {
        copy_nonoverlapping(output, input.add(context_size), context_size);
        write_input_control_context(input, 1 | (1u32 << endpoint_id));
        let slot_context = input.add(context_size);
        let slot_dword0 = read_volatile(slot_context.cast::<u32>());
        write_volatile(
            slot_context.cast::<u32>(),
            (slot_dword0 & !(0x1f << 27)) | ((endpoint_id as u32) << 27),
        );
        let endpoint_context_index = 1 + endpoint_id as usize;
        let endpoint_context = input
            .add(endpoint_context_index * context_size)
            .cast::<u32>();
        write_volatile(endpoint_context, interval << 16);
        write_volatile(
            endpoint_context.add(1),
            (ENDPOINT_TYPE_INTERRUPT_IN << 3)
                | (3 << 1)
                | ((endpoint.max_packet_size as u32) << 16),
        );
        write_volatile(endpoint_context.add(2), transfer_ring_address as u32 | 1);
        write_volatile(
            endpoint_context.add(3),
            (transfer_ring_address >> 32) as u32,
        );
        write_volatile(
            endpoint_context.add(4),
            endpoint.max_packet_size as u32 | ((endpoint.max_packet_size as u32) << 16),
        );
        fence(Ordering::Release);
        issue_command(
            driver,
            input_context_address,
            0,
            TRB_TYPE_CONFIGURE_ENDPOINT,
            driver.slot,
        )?;
    }
    driver.endpoint = endpoint_id;
    driver.max_packet_size = endpoint.max_packet_size;
    Ok(())
}

fn configuration_has_mass_storage_class(configuration: &[u8]) -> bool {
    configuration_has_interface_class(configuration, 0x08)
}

fn configuration_has_interface_class(configuration: &[u8], class: u8) -> bool {
    if configuration.len() < 9 {
        return false;
    }
    // Scan only bounded, complete interface-descriptor candidates. This deliberately
    // errs toward claiming a malformed class-08 descriptor so it cannot trigger fallback.
    (9..configuration.len().saturating_sub(8)).any(|offset| {
        configuration[offset] >= 9
            && configuration[offset + 1] == 4
            && configuration[offset + 5] == class
    })
}

unsafe fn configure_bulk_endpoints(
    driver: &mut Driver,
    context_size: usize,
    input_context_address: u64,
    output_context_address: u64,
    endpoints: BulkEndpoints,
) -> Result<(), Error> {
    let in_id = (endpoints.bulk_in_address & 0x0f) * 2 + 1;
    let out_id = (endpoints.bulk_out_address & 0x0f) * 2;
    if in_id == 0 || out_id == 0 || in_id > 31 || out_id > 31 {
        return Err(Error::UnsupportedEndpoint);
    }
    let max_endpoint_id = in_id.max(out_id);
    let in_ring_address = unsafe { addr_of!(DMA.bulk_in_ring.0) as u64 };
    let out_ring_address = unsafe { addr_of!(DMA.bulk_out_ring.0) as u64 };
    let input = input_context_address as *mut u8;
    let output = output_context_address as *const u8;
    unsafe {
        copy_nonoverlapping(output, input.add(context_size), context_size);
        write_input_control_context(input, 1 | (1u32 << in_id) | (1u32 << out_id));
        let slot = input.add(context_size).cast::<u32>();
        let slot_dword0 = read_volatile(slot);
        write_volatile(
            slot,
            (slot_dword0 & !(0x1f << 27)) | ((max_endpoint_id as u32) << 27),
        );
        write_bulk_endpoint_context(
            input,
            context_size,
            in_id,
            ENDPOINT_TYPE_BULK_IN,
            endpoints.bulk_in_max_packet_size,
            in_ring_address,
        );
        write_bulk_endpoint_context(
            input,
            context_size,
            out_id,
            ENDPOINT_TYPE_BULK_OUT,
            endpoints.bulk_out_max_packet_size,
            out_ring_address,
        );
        fence(Ordering::Release);
        issue_command(
            driver,
            input_context_address,
            0,
            TRB_TYPE_CONFIGURE_ENDPOINT,
            driver.slot,
        )?;
    }
    driver.bulk_in_endpoint = endpoints.bulk_in_address;
    driver.bulk_out_endpoint = endpoints.bulk_out_address;
    driver.bulk_in_packet_size = endpoints.bulk_in_max_packet_size;
    driver.bulk_out_packet_size = endpoints.bulk_out_max_packet_size;
    Ok(())
}

unsafe fn write_bulk_endpoint_context(
    input: *mut u8,
    context_size: usize,
    endpoint_id: u8,
    endpoint_type: u32,
    max_packet_size: u16,
    ring_address: u64,
) {
    let endpoint = unsafe {
        input
            .add((1 + endpoint_id as usize) * context_size)
            .cast::<u32>()
    };
    unsafe {
        write_volatile(endpoint, 0); // Bulk endpoints have no periodic interval.
        write_volatile(
            endpoint.add(1),
            (endpoint_type << 3) | (3 << 1) | ((max_packet_size as u32) << 16),
        );
        write_volatile(endpoint.add(2), ring_address as u32 | 1);
        write_volatile(endpoint.add(3), (ring_address >> 32) as u32);
        write_volatile(endpoint.add(4), max_packet_size as u32);
    }
}

fn initialize_mass_storage(driver: &mut Driver) -> Result<u32, Error> {
    let mut inquiry = [0u8; 36];
    require_bot_passed(execute_bot_command(
        driver,
        &usb_msc::inquiry_cdb(),
        Some(&mut inquiry),
    )?)?;

    match execute_bot_command(driver, &usb_msc::test_unit_ready_cdb(), None)? {
        CswStatus::Passed => {}
        CswStatus::Failed => {
            let mut sense = [0u8; 18];
            require_bot_passed(execute_bot_command(
                driver,
                &usb_msc::request_sense_cdb(),
                Some(&mut sense),
            )?)?;
            return Err(Error::MassStorageCommandFailed);
        }
    }

    let mut capacity = [0u8; 8];
    require_bot_passed(execute_bot_command(
        driver,
        &usb_msc::read_capacity10_cdb(),
        Some(&mut capacity),
    )?)?;
    usb_msc::parse_read_capacity10(&capacity).map_err(Error::MassStorageBot)
}

fn require_bot_passed(status: CswStatus) -> Result<(), Error> {
    if status == CswStatus::Passed {
        Ok(())
    } else {
        Err(Error::MassStorageCommandFailed)
    }
}

fn execute_bot_command(
    driver: &mut Driver,
    cdb: &[u8],
    data_in: Option<&mut [u8]>,
) -> Result<CswStatus, Error> {
    ensure_device_connected(driver)?;
    let data_length = data_in.as_ref().map_or(0, |data| data.len());
    if data_length > usb_msc::SECTOR_SIZE {
        return Err(Error::MassStorageInvalidRead);
    }
    let transfer_length = u32::try_from(data_length).map_err(|_| Error::MassStorageInvalidRead)?;
    let tag = driver.bot_tag;
    driver.bot_tag = driver.bot_tag.wrapping_add(1);
    if driver.bot_tag == 0 {
        driver.bot_tag = 1;
    }
    let cbw =
        Cbw::new(tag, transfer_length, data_length != 0, 0, cdb).map_err(Error::MassStorageBot)?;
    let cbw_ptr = unsafe { addr_of_mut!(DMA.cbw_buffer.0).cast::<u8>() };
    for (index, byte) in cbw.as_bytes().iter().copied().enumerate() {
        unsafe { write_volatile(cbw_ptr.add(index), byte) };
    }
    let result = (|| {
        bulk_transfer(driver, false, cbw_ptr, usb_msc::CBW_BYTES)?;
        // Count only a CBW that reached the device, not a denied pre-submit path.
        driver.bot_command_count = driver.bot_command_count.saturating_add(1);

        if let Some(data) = data_in {
            let data_ptr = unsafe { addr_of_mut!(DMA.data_buffer.0).cast::<u8>() };
            for index in 0..data.len() {
                unsafe { write_volatile(data_ptr.add(index), 0) };
            }
            bulk_transfer(driver, true, data_ptr, data.len())?;
            fence(Ordering::Acquire);
            for (index, byte) in data.iter_mut().enumerate() {
                *byte = unsafe { read_volatile(data_ptr.add(index)) };
            }
        }

        let csw_ptr = unsafe { addr_of_mut!(DMA.csw_buffer.0).cast::<u8>() };
        for index in 0..usb_msc::CSW_BYTES {
            unsafe { write_volatile(csw_ptr.add(index), 0) };
        }
        bulk_transfer(driver, true, csw_ptr, usb_msc::CSW_BYTES)?;
        fence(Ordering::Acquire);
        let mut csw_bytes = [0u8; usb_msc::CSW_BYTES];
        for (index, byte) in csw_bytes.iter_mut().enumerate() {
            *byte = unsafe { read_volatile(csw_ptr.add(index)) };
        }
        let parsed =
            usb_msc::parse_csw(&csw_bytes, tag, transfer_length).map_err(Error::MassStorageBot)?;
        if parsed.status == CswStatus::Passed && parsed.residue != 0 {
            return Err(Error::MassStorageBot(BotError::CswResidue));
        }
        Ok(parsed.status)
    })();
    match result {
        Ok(status) => Ok(status),
        Err(Error::DeviceDisconnected) => Err(Error::DeviceDisconnected),
        Err(error) => {
            if driver.connection.can_submit_io() {
                recover_bot(driver).map_err(|_| Error::MassStorageRecoveryFailed)?;
            }
            Err(error)
        }
    }
}

fn bulk_transfer(
    driver: &mut Driver,
    data_in: bool,
    buffer: *mut u8,
    length: usize,
) -> Result<(), Error> {
    ensure_device_connected(driver)?;
    if length == 0 || length > 0x00ff_ffff {
        return Err(Error::MassStorageInvalidRead);
    }
    let endpoint_id = if data_in {
        if driver.bulk_in_packet_size == 0 {
            return Err(Error::UnsupportedEndpoint);
        }
        (driver.bulk_in_endpoint & 0x0f) * 2 + 1
    } else {
        if driver.bulk_out_packet_size == 0 {
            return Err(Error::UnsupportedEndpoint);
        }
        (driver.bulk_out_endpoint & 0x0f) * 2
    };
    let (ring, ring_base, cursor) = unsafe {
        if data_in {
            (
                addr_of_mut!(DMA.bulk_in_ring.0).cast::<Trb>(),
                addr_of!(DMA.bulk_in_ring.0) as u64,
                &mut driver.bulk_in_cursor,
            )
        } else {
            (
                addr_of_mut!(DMA.bulk_out_ring.0).cast::<Trb>(),
                addr_of!(DMA.bulk_out_ring.0) as u64,
                &mut driver.bulk_out_cursor,
            )
        }
    };
    let trb = Trb {
        parameter: buffer as u64,
        status: length as u32,
        control: (TRB_TYPE_NORMAL << TRB_TYPE_SHIFT) | TRB_IOC | if data_in { TRB_ISP } else { 0 },
    };
    let trb_address = unsafe { push_ring_trb(ring, ring_base, TRANSFER_TRB_COUNT, cursor, trb) };
    unsafe {
        fence(Ordering::Release);
        ring_doorbell(driver.doorbells, driver.slot, endpoint_id as u32);
    }
    let event = unsafe { wait_for_transfer_event(driver, endpoint_id, false)? };
    let completion = (event.status >> 24) as u8;
    if event.parameter != trb_address {
        return Err(Error::TransferFailed(completion));
    }
    if completion == COMPLETION_STALL {
        return Err(Error::MassStorageStall);
    }
    if completion != COMPLETION_SUCCESS {
        return Err(Error::TransferFailed(completion));
    }
    let residual = (event.status & 0x00ff_ffff) as usize;
    if residual > length || length - residual != length {
        return Err(Error::MassStorageTransferLength);
    }
    Ok(())
}

fn recover_bot(driver: &mut Driver) -> Result<(), Error> {
    let interface_number = driver.interface_number;
    let bulk_in_endpoint = driver.bulk_in_endpoint;
    let bulk_out_endpoint = driver.bulk_out_endpoint;
    unsafe {
        control_transfer(
            driver,
            SetupPacket::no_data(0x21, 0xff, 0, interface_number as u16),
        )?;
        control_transfer(
            driver,
            SetupPacket::no_data(0x02, 1, 0, bulk_in_endpoint as u16),
        )?;
        control_transfer(
            driver,
            SetupPacket::no_data(0x02, 1, 0, bulk_out_endpoint as u16),
        )?;
    }
    Ok(())
}

fn read_one_sector(driver: &mut Driver, lba: u32, output: &mut [u8]) -> Result<(), Error> {
    let cdb = usb_msc::read10_cdb(lba, 1, driver.sector_count).map_err(Error::MassStorageBot)?;
    if output.len() != usb_msc::SECTOR_SIZE {
        return Err(Error::MassStorageInvalidRead);
    }
    let status = execute_bot_command(driver, &cdb, Some(output))?;
    require_bot_passed(status)
}

unsafe fn update_ep0_max_packet(
    driver: &mut Driver,
    context_size: usize,
    input_context_address: u64,
    output_context_address: u64,
    max_packet_size: u16,
) -> Result<(), Error> {
    let input = input_context_address as *mut u8;
    let output_ep0 = unsafe { (output_context_address as *const u8).add(context_size) };
    let input_ep0 = unsafe { input.add(2 * context_size) };
    unsafe {
        write_input_control_context(input, 1 << 1);
        copy_nonoverlapping(output_ep0, input_ep0, context_size);
        let ep0_dw1 = input_ep0.add(4).cast::<u32>();
        let old = read_volatile(ep0_dw1);
        write_volatile(
            ep0_dw1,
            (old & 0x0000_ffff) | ((max_packet_size as u32) << 16),
        );
        fence(Ordering::Release);
        issue_command(
            driver,
            input_context_address,
            0,
            TRB_TYPE_EVALUATE_CONTEXT,
            driver.slot,
        )?;
    }
    Ok(())
}

unsafe fn initialize_address_context(
    input_context_address: u64,
    context_size: usize,
    port: u8,
    speed: u8,
    max_packet_size: u16,
    ep0_ring_address: u64,
) {
    let input = input_context_address as *mut u8;
    unsafe {
        write_input_control_context(input, 0x3);
        let slot = input.add(context_size).cast::<u32>();
        write_volatile(slot, ((speed as u32) << 20) | (1 << 27));
        write_volatile(slot.add(1), (port as u32) << 16);
        let ep0 = input.add(2 * context_size).cast::<u32>();
        write_volatile(ep0, 0);
        write_volatile(
            ep0.add(1),
            (ENDPOINT_TYPE_CONTROL << 3) | (3 << 1) | ((max_packet_size as u32) << 16),
        );
        write_volatile(ep0.add(2), ep0_ring_address as u32 | 1);
        write_volatile(ep0.add(3), (ep0_ring_address >> 32) as u32);
        write_volatile(ep0.add(4), 8);
    }
}

unsafe fn issue_command(
    driver: &mut Driver,
    parameter: u64,
    status: u32,
    trb_type: u32,
    slot: u8,
) -> Result<u8, Error> {
    ensure_device_connected(driver)?;
    let ring = unsafe { addr_of_mut!(DMA.command_ring.0).cast::<Trb>() };
    let ring_base = ring as u64;
    let trb = Trb {
        parameter,
        status,
        control: (trb_type << TRB_TYPE_SHIFT) | ((slot as u32) << 24),
    };
    let command_address = unsafe {
        push_ring_trb(
            ring,
            ring_base,
            COMMAND_TRB_COUNT,
            &mut driver.command_cursor,
            trb,
        )
    };
    unsafe {
        fence(Ordering::Release);
        ring_doorbell(driver.doorbells, 0, 0);
    }
    for _ in 0..TRANSFER_SPIN_LIMIT {
        ensure_device_connected(driver)?;
        if let Some(event) = unsafe { take_event(driver) } {
            let event_type = (event.control >> TRB_TYPE_SHIFT) & 0x3f;
            if event_type == TRB_TYPE_HOST_CONTROLLER_EVENT {
                stop_driver(driver, Error::ControllerNotReady);
                return Err(Error::ControllerNotReady);
            }
            if event_type == TRB_TYPE_PORT_STATUS_EVENT {
                if handle_port_status_event(driver, event) {
                    return Err(Error::DeviceDisconnected);
                }
                continue;
            }
            if event_type == TRB_TYPE_COMMAND_COMPLETION_EVENT && event.parameter == command_address
            {
                let completion = (event.status >> 24) as u8;
                if completion != COMPLETION_SUCCESS {
                    return Err(Error::CommandFailed(completion));
                }
                return Ok((event.control >> 24) as u8);
            }
        }
        core::hint::spin_loop();
    }
    Err(Error::CommandTimeout)
}

unsafe fn queue_interrupt_transfer(driver: &mut Driver) -> Result<(), Error> {
    ensure_device_connected(driver)?;
    let ring = unsafe { addr_of_mut!(DMA.interrupt_ring.0).cast::<Trb>() };
    let ring_base = ring as u64;
    let report_buffer = unsafe { addr_of_mut!(DMA.report_buffer.0).cast::<u8>() };
    for index in 0..8 {
        unsafe { write_volatile(report_buffer.add(index), 0) };
    }
    let trb = Trb {
        parameter: report_buffer as u64,
        status: 8,
        control: (TRB_TYPE_NORMAL << TRB_TYPE_SHIFT) | TRB_ISP | TRB_IOC,
    };
    unsafe {
        push_ring_trb(
            ring,
            ring_base,
            TRANSFER_TRB_COUNT,
            &mut driver.interrupt_cursor,
            trb,
        );
        fence(Ordering::Release);
        ring_doorbell(driver.doorbells, driver.slot, driver.endpoint as u32);
    }
    Ok(())
}

unsafe fn take_event(driver: &mut Driver) -> Option<Trb> {
    let event_ring = unsafe { addr_of_mut!(DMA.event_ring.0).cast::<Trb>() };
    let current = unsafe { event_ring.add(driver.event_index) };
    let control = unsafe { read_volatile(addr_of!((*current).control)) };
    if control & TRB_CYCLE != u32::from(driver.event_cycle) {
        return None;
    }
    fence(Ordering::Acquire);
    let event = Trb {
        parameter: unsafe { read_volatile(addr_of!((*current).parameter)) },
        status: unsafe { read_volatile(addr_of!((*current).status)) },
        control: unsafe { read_volatile(addr_of!((*current).control)) },
    };
    if event.control & TRB_CYCLE != u32::from(driver.event_cycle) {
        return None;
    }
    driver.event_index += 1;
    if driver.event_index == EVENT_TRB_COUNT {
        driver.event_index = 0;
        driver.event_cycle = !driver.event_cycle;
    }
    let dequeue = event_ring as u64 + (driver.event_index * size_of::<Trb>()) as u64;
    unsafe { write_mmio64(driver.runtime, RT_ERDP, dequeue | ERDP_EHB) };
    Some(event)
}

unsafe fn push_ring_trb(
    ring: *mut Trb,
    ring_base: u64,
    ring_count: usize,
    cursor: &mut RingCursor,
    mut trb: Trb,
) -> u64 {
    if cursor.index == ring_count - 1 {
        let link = Trb {
            parameter: ring_base,
            status: 0,
            control: (TRB_TYPE_LINK << TRB_TYPE_SHIFT) | TRB_ENT,
        };
        unsafe { write_published_trb(ring.add(cursor.index), link, cursor.cycle) };
        cursor.index = 0;
        cursor.cycle = !cursor.cycle;
    }
    let address = unsafe { ring.add(cursor.index) };
    trb.control &= !TRB_CYCLE;
    unsafe { write_published_trb(address, trb, cursor.cycle) };
    cursor.index += 1;
    address as u64
}

unsafe fn write_published_trb(destination: *mut Trb, trb: Trb, cycle: bool) {
    unsafe {
        write_volatile(addr_of_mut!((*destination).parameter), trb.parameter);
        write_volatile(addr_of_mut!((*destination).status), trb.status);
        let opposite = u32::from(!cycle);
        write_volatile(
            addr_of_mut!((*destination).control),
            (trb.control & !TRB_CYCLE) | opposite,
        );
        fence(Ordering::Release);
        write_volatile(
            addr_of_mut!((*destination).control),
            (trb.control & !TRB_CYCLE) | u32::from(cycle),
        );
    }
}

unsafe fn initialize_link_trb(ring_base: u64, ring_count: usize) {
    let ring = ring_base as *mut Trb;
    let link = Trb {
        parameter: ring_base,
        status: 0,
        control: (TRB_TYPE_LINK << TRB_TYPE_SHIFT) | TRB_ENT,
    };
    unsafe { write_published_trb(ring.add(ring_count - 1), link, true) };
}

unsafe fn find_and_reset_keyboard_port(
    operational: u64,
    port_count: u8,
) -> Result<(u8, u8), Error> {
    let mut saw_unsupported_speed = false;
    for port in 1..=port_count {
        let offset = OP_PORTSC_BASE + (port as u32 - 1) * OP_PORTSC_STRIDE;
        let initial = mmio_read32(operational, offset);
        if initial & PORTSC_CCS == 0 {
            continue;
        }
        let speed = ((initial & PORTSC_SPEED_MASK) >> 10) as u8;
        if !matches!(speed, 1 | 2 | 3) {
            saw_unsupported_speed = true;
            continue;
        }
        // Write only Port Power and Port Reset. Avoid echoing RW1C status bits,
        // which could accidentally clear connection/enable change evidence.
        unsafe { write_mmio32(operational, offset, PORTSC_PP | PORTSC_PR) };
        let mut reset = false;
        for _ in 0..REGISTER_SPIN_LIMIT {
            let status = mmio_read32(operational, offset);
            if status & PORTSC_CCS == 0 {
                break;
            }
            if status & PORTSC_PR == 0 && status & PORTSC_PED != 0 {
                reset = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !reset {
            return Err(Error::PortResetTimeout);
        }
        let final_status = mmio_read32(operational, offset);
        unsafe { acknowledge_port_status_changes(operational, offset, final_status) };
        return Ok((port, ((final_status & PORTSC_SPEED_MASK) >> 10) as u8));
    }
    if saw_unsupported_speed {
        Err(Error::UnsupportedSpeed)
    } else {
        Err(Error::NoDevice)
    }
}

unsafe fn stop_and_reset_controller(operational: u64) -> Result<(), Error> {
    let command = mmio_read32(operational, OP_USBCMD) & !(USBCMD_RUN | USBCMD_INTE);
    unsafe { write_mmio32(operational, OP_USBCMD, command) };
    let mut halted = false;
    for _ in 0..REGISTER_SPIN_LIMIT {
        if mmio_read32(operational, OP_USBSTS) & USBSTS_HCH != 0 {
            halted = true;
            break;
        }
        core::hint::spin_loop();
    }
    if !halted {
        return Err(Error::ControllerTimeout);
    }
    unsafe { write_mmio32(operational, OP_USBCMD, command | USBCMD_HCRST) };
    let force_timeout = forced_fault() == "controller_timeout";
    let mut reset = false;
    for _ in 0..REGISTER_SPIN_LIMIT {
        let status = mmio_read32(operational, OP_USBCMD);
        if status & USBCMD_HCRST == 0 && !force_timeout {
            reset = true;
            break;
        }
        core::hint::spin_loop();
    }
    if !reset {
        return Err(Error::ControllerTimeout);
    }
    for _ in 0..REGISTER_SPIN_LIMIT {
        if mmio_read32(operational, OP_USBSTS) & USBSTS_CNR == 0 {
            unsafe { write_mmio32(operational, OP_USBSTS, u32::MAX) };
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(Error::ControllerTimeout)
}

unsafe fn handoff_legacy_ownership(base: u64, hcc1: u32) -> Result<(), Error> {
    let pointer = ((hcc1 >> 16) & 0xffff) as u64 * 4;
    if pointer == 0 {
        return Ok(());
    }
    let mut offset = pointer;
    let mut visited = [0u64; 32];
    for index in 0..visited.len() {
        if offset + 8 > 0x10000 || visited[..index].contains(&offset) {
            return Err(Error::UnsupportedController);
        }
        visited[index] = offset;
        let header = mmio_read32(base, offset as u32);
        let capability_id = header & 0xff;
        let next = ((header >> 8) & 0xff) as u64 * 4;
        if capability_id == 1 {
            let control = mmio_read32(base, offset as u32 + 4);
            unsafe { write_mmio32(base, offset as u32 + 4, control | (1 << 24)) };
            let mut yielded = false;
            for _ in 0..REGISTER_SPIN_LIMIT {
                if mmio_read32(base, offset as u32 + 4) & (1 << 16) == 0 {
                    yielded = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !yielded {
                return Err(Error::LegacyHandoffTimeout);
            }
            let current = mmio_read32(base, offset as u32 + 4);
            unsafe { write_mmio32(base, offset as u32 + 4, (current & !0xffff) | (1 << 24)) };
            return Ok(());
        }
        if next == 0 {
            return Ok(());
        }
        offset = offset.saturating_add(next);
    }
    Err(Error::UnsupportedController)
}

unsafe fn probe_bar0(address: PciAddress) -> Result<(u64, u32, u16), Error> {
    let command =
        unsafe { pci::read_config(address, PCI_COMMAND) }.map_err(|_| Error::PciConfig)? as u16;
    let original_low =
        unsafe { pci::read_config(address, PCI_BAR0) }.map_err(|_| Error::PciConfig)?;
    let bar_type = (original_low >> 1) & 3;
    if original_low & 1 != 0 || !matches!(bar_type, 0 | 2) {
        return Err(Error::UnsupportedBar);
    }
    let is_64_bit = bar_type == 2;
    let original_high = if is_64_bit {
        unsafe { pci::read_config(address, PCI_BAR0 + 4) }.map_err(|_| Error::PciConfig)?
    } else {
        0
    };
    if unsafe {
        pci::write_config(
            address,
            PCI_COMMAND,
            (command & !(PCI_COMMAND_IO | PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER)) as u32,
        )
    }
    .is_err()
    {
        restore_command(address, command);
        return Err(Error::PciConfig);
    }
    let probe_result = (|| {
        unsafe { pci::write_config(address, PCI_BAR0, u32::MAX) }.map_err(|_| Error::PciConfig)?;
        if is_64_bit {
            unsafe { pci::write_config(address, PCI_BAR0 + 4, u32::MAX) }
                .map_err(|_| Error::PciConfig)?;
        }
        let mask_low =
            unsafe { pci::read_config(address, PCI_BAR0) }.map_err(|_| Error::PciConfig)?;
        let mask_high = if is_64_bit {
            unsafe { pci::read_config(address, PCI_BAR0 + 4) }.map_err(|_| Error::PciConfig)?
        } else {
            0
        };
        let mask = ((mask_high as u64) << 32) | ((mask_low & 0xffff_fff0) as u64);
        let base = ((original_high as u64) << 32) | ((original_low & 0xffff_fff0) as u64);
        let size = (!mask).wrapping_add(1);
        let end = base.checked_add(size).ok_or(Error::InvalidBar)?;
        if mask == 0
            || size > u32::MAX as u64
            || size < 0x1000
            || size > 0x20_0000
            || !size.is_power_of_two()
            || base == 0
            || base & (size - 1) != 0
            || base < 0xc000_0000
            || end > 0x1_0000_0000
            || (base >> 21) != ((end - 1) >> 21)
        {
            return Err(Error::InvalidBar);
        }
        Ok((base, size as u32))
    })();
    let restore_low = unsafe { pci::write_config(address, PCI_BAR0, original_low) };
    let restore_high = if is_64_bit {
        unsafe { pci::write_config(address, PCI_BAR0 + 4, original_high) }
    } else {
        Ok(())
    };
    restore_command(address, command);
    if restore_low.is_err() || restore_high.is_err() {
        return Err(Error::PciConfig);
    }
    let (base, size) = probe_result?;
    Ok((base, size, command))
}

unsafe fn deactivate_controller(
    address: PciAddress,
    bar_base: u64,
    bar_size: u32,
    original_command: u16,
) -> ControllerStopStatus {
    if bar_size >= 0x20 && bar_base >= 0xc000_0000 && bar_base < 0x1_0000_0000 {
        let cap_length =
            unsafe { read_volatile((bar_base + CAP_CAPLENGTH as u64) as *const u8) } as u32;
        if cap_length >= 0x20 && cap_length as u64 + OP_USBSTS as u64 + 4 <= bar_size as u64 {
            let operational = bar_base + cap_length as u64;
            return stop_controller_sequence(
                || {
                    let command = mmio_read32(operational, OP_USBCMD) & !(USBCMD_RUN | USBCMD_INTE);
                    unsafe { write_mmio32(operational, OP_USBCMD, command) };
                },
                || {
                    for _ in 0..REGISTER_SPIN_LIMIT {
                        if mmio_read32(operational, OP_USBSTS) & USBSTS_HCH != 0 {
                            return true;
                        }
                        core::hint::spin_loop();
                    }
                    false
                },
                || {
                    let _ = unsafe { pci::disable_message_signaled_interrupts(address) };
                    restore_command(
                        address,
                        (original_command | PCI_COMMAND_MEMORY) & !PCI_COMMAND_BUS_MASTER,
                    );
                    matches!(
                        unsafe { pci::read_config(address, PCI_COMMAND) },
                        Ok(value)
                            if value as u16 & PCI_COMMAND_BUS_MASTER == 0
                                && value as u16 & PCI_COMMAND_MEMORY != 0
                    )
                },
            );
        }
    }
    ControllerStopStatus {
        halted: false,
        bus_master_disabled: false,
    }
}

fn restore_command(address: PciAddress, command: u16) {
    let _ = unsafe { pci::write_config(address, PCI_COMMAND, command as u32) };
}

fn dma_arena_valid() -> bool {
    let base = addr_of!(DMA) as u64;
    let Some(end) = base.checked_add(size_of::<DmaArena>() as u64) else {
        return false;
    };
    base >= DMA_ADDRESS_MINIMUM && base & 0xfff == 0 && end <= DMA_ADDRESS_LIMIT
}

unsafe fn write_input_control_context(input: *mut u8, add_flags: u32) {
    unsafe {
        write_volatile(input.cast::<u32>(), 0);
        write_volatile(input.add(4).cast::<u32>(), add_flags);
    }
}

fn decode_capability_header(value: u32) -> (u8, u16) {
    (value as u8, (value >> 16) as u16)
}

fn endpoint_context_interval(speed: u8, descriptor_interval: u8) -> Option<u32> {
    if descriptor_interval == 0 {
        return None;
    }
    match speed {
        1 | 2 => {
            let microframes = descriptor_interval as u32 * 8;
            Some((31 - microframes.leading_zeros()).clamp(3, 10))
        }
        3 if descriptor_interval <= 16 => Some((descriptor_interval - 1) as u32),
        _ => None,
    }
}

fn stop_driver(driver: &mut Driver, reason: Error) -> ControllerStopStatus {
    driver.connection.disable();
    unsafe {
        let status = deactivate_controller(
            driver.pci,
            driver.bar_base,
            driver.bar_size,
            driver.original_command,
        );
        addr_of_mut!(DRIVER_READY).write(false);
        if driver.mode == DeviceMode::MassStorage {
            addr_of_mut!(MASS_STORAGE_PROBE).write(MassStorageProbeStatus::Failed(reason));
        }
        let mapper_available = addr_of!(MMIO_MAPPER).read().is_some();
        if reason == Error::DeviceDisconnected
            && driver.mode == DeviceMode::Keyboard
            && !driver.msi_enabled
            && status.halted
            && status.bus_master_disabled
            && mapper_available
        {
            let mut gate = ReconnectGate::disabled();
            if gate.arm(status) {
                addr_of_mut!(RECONNECT).write(Some(ReconnectContext {
                    device: driver.device,
                    port: driver.port,
                    port_count: driver.port_count,
                    operational: driver.operational,
                    gate,
                }));
            }
        } else {
            addr_of_mut!(RECONNECT).write(None);
        }
        status
    }
}

fn disconnect_driver(driver: &mut Driver) {
    let port = driver.port;
    let status = stop_driver(driver, Error::DeviceDisconnected);
    unsafe {
        addr_of_mut!(DISCONNECT_REPORT).write(Some(DisconnectReport {
            port,
            halted: status.halted,
            bus_master_disabled: status.bus_master_disabled,
        }));
    }
}

fn ensure_device_connected(driver: &mut Driver) -> Result<(), Error> {
    if !driver.connection.can_submit_io() {
        return Err(Error::DeviceDisconnected);
    }
    let offset = OP_PORTSC_BASE + (driver.port as u32 - 1) * OP_PORTSC_STRIDE;
    let portsc = mmio_read32(driver.operational, offset);
    if driver
        .connection
        .observe_port_connected(portsc & PORTSC_CCS != 0)
    {
        disconnect_driver(driver);
        return Err(Error::DeviceDisconnected);
    }
    if driver.connection.can_submit_io() {
        Ok(())
    } else {
        Err(Error::DeviceDisconnected)
    }
}

fn handle_port_status_event(driver: &mut Driver, event: Trb) -> bool {
    let trb_type = (event.control >> TRB_TYPE_SHIFT) & 0x3f;
    let Some(port) = event_port_id(trb_type, TRB_TYPE_PORT_STATUS_EVENT, event.parameter) else {
        return false;
    };
    if port > driver.port_count {
        return false;
    }
    let offset = OP_PORTSC_BASE + (port as u32 - 1) * OP_PORTSC_STRIDE;
    let portsc = mmio_read32(driver.operational, offset);
    unsafe { acknowledge_port_status_changes(driver.operational, offset, portsc) };
    if port == driver.port
        && driver
            .connection
            .observe_port_connected(portsc & PORTSC_CCS != 0)
    {
        disconnect_driver(driver);
        return true;
    }
    !driver.connection.can_submit_io()
}

unsafe fn acknowledge_port_status_changes(operational: u64, offset: u32, portsc: u32) {
    if portsc & PORTSC_CHANGE_MASK != 0 {
        unsafe { write_mmio32(operational, offset, portsc_acknowledgement_value(portsc)) };
    }
}

unsafe fn ring_doorbell(doorbells: u64, doorbell: u8, target: u32) {
    unsafe { write_volatile((doorbells + doorbell as u64 * 4) as *mut u32, target) };
}

fn mmio_read32(base: u64, offset: u32) -> u32 {
    fence(Ordering::SeqCst);
    let value = unsafe { read_volatile((base + offset as u64) as *const u32) };
    fence(Ordering::SeqCst);
    value
}

unsafe fn write_mmio32(base: u64, offset: u32, value: u32) {
    fence(Ordering::SeqCst);
    unsafe { write_volatile((base + offset as u64) as *mut u32, value) };
    fence(Ordering::SeqCst);
}

unsafe fn write_mmio64(base: u64, offset: u32, value: u64) {
    unsafe {
        write_mmio32(base, offset, value as u32);
        write_mmio32(base, offset + 4, (value >> 32) as u32);
    }
}

fn forced_fault() -> &'static str {
    #[cfg(northstar_xhci_test_fault)]
    {
        env!("NORTHSTAR_XHCI_TEST_FAULT")
    }
    #[cfg(not(northstar_xhci_test_fault))]
    {
        "none"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_cursor_publishes_link_and_toggles_cycle_at_segment_end() {
        let mut ring = [ZERO_TRB; 4];
        let mut cursor = RingCursor::new();
        let base = ring.as_mut_ptr() as u64;
        unsafe {
            for index in 0..3 {
                let address = push_ring_trb(
                    ring.as_mut_ptr(),
                    base,
                    ring.len(),
                    &mut cursor,
                    Trb {
                        parameter: index,
                        status: 0,
                        control: TRB_TYPE_NORMAL << TRB_TYPE_SHIFT,
                    },
                );
                assert_eq!(address, base + (index as u64) * 16);
            }
            let wrapped = push_ring_trb(
                ring.as_mut_ptr(),
                base,
                ring.len(),
                &mut cursor,
                Trb {
                    parameter: 4,
                    status: 0,
                    control: TRB_TYPE_NORMAL << TRB_TYPE_SHIFT,
                },
            );
            assert_eq!(wrapped, base);
        }
        assert_eq!(cursor.cycle, false);
        assert_eq!((ring[3].control >> TRB_TYPE_SHIFT) & 0x3f, TRB_TYPE_LINK);
        assert_eq!(ring[3].parameter, base);
        assert_eq!(ring[0].control & TRB_CYCLE, 0);
    }

    #[test]
    fn report_event_fields_are_bounded_to_the_boot_keyboard_endpoint() {
        let event = Trb {
            parameter: 0,
            status: (COMPLETION_SUCCESS as u32) << 24,
            control: (TRB_TYPE_TRANSFER_EVENT << TRB_TYPE_SHIFT) | (3 << 16) | (1 << 24),
        };
        assert_eq!(
            (event.control >> TRB_TYPE_SHIFT) & 0x3f,
            TRB_TYPE_TRANSFER_EVENT
        );
        assert_eq!(((event.control >> 16) & 0x1f) as u8, 3);
        assert_eq!(((event.control >> 24) & 0xff) as u8, 1);
        assert_eq!((event.status >> 24) as u8, COMPLETION_SUCCESS);
    }

    #[test]
    fn capability_header_decodes_length_and_version_from_the_aligned_dword() {
        assert_eq!(decode_capability_header(0x0100_0040), (0x40, 0x0100));
    }

    #[test]
    fn endpoint_interval_uses_speed_specific_xhci_encoding() {
        assert_eq!(endpoint_context_interval(1, 10), Some(6));
        assert_eq!(endpoint_context_interval(2, 255), Some(10));
        assert_eq!(endpoint_context_interval(3, 10), Some(9));
        assert_eq!(endpoint_context_interval(3, 17), None);
        assert_eq!(endpoint_context_interval(3, 0), None);
        assert_eq!(endpoint_context_interval(4, 10), None);
    }

    #[test]
    fn input_control_flags_land_in_the_control_context_not_the_slot_context() {
        #[repr(align(64))]
        struct AlignedContext([u8; 64]);

        let mut context = AlignedContext([0xa5; 64]);
        unsafe { write_input_control_context(context.0.as_mut_ptr(), 0x1234_5678) };
        assert_eq!(u32::from_ne_bytes(context.0[0..4].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_ne_bytes(context.0[4..8].try_into().unwrap()),
            0x1234_5678
        );
        assert!(context.0[8..].iter().all(|byte| *byte == 0xa5));
    }
}
