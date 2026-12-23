//! Interrupt-driven RX and bounded-ring Intel 82540EM/e1000 driver.
//!
//! DMA descriptors and packet buffers are static kernel BSS objects. They are
//! identity-mapped, below 1 GiB, never handed to task allocators, and retained
//! for the lifetime of the kernel. The driver intentionally exposes raw Ethernet
//! frames only; it does not implement ARP, IP, UDP, or TCP.

use core::mem::MaybeUninit;
use core::ptr::{addr_of, addr_of_mut, copy_nonoverlapping, read_volatile, write_volatile};
use core::sync::atomic::{fence, AtomicBool, AtomicU64, Ordering};

use crate::network::{
    parse_ethernet_header, FrameError, RingError, TxRingState, E1000_RING_DESCRIPTORS,
    MAX_ETHERNET_FRAME_BYTES,
};
use crate::pci::{self, PciAddress, PciDevice};

const REG_CTRL: u32 = 0x0000;
const REG_STATUS: u32 = 0x0008;
const REG_ICR: u32 = 0x00c0;
const REG_IMS: u32 = 0x00d0;
const REG_IMC: u32 = 0x00d8;
const REG_RCTL: u32 = 0x0100;
const REG_TCTL: u32 = 0x0400;
const REG_TIPG: u32 = 0x0410;
const REG_RAL0: u32 = 0x5400;
const REG_RAH0: u32 = 0x5404;
const REG_MTA: u32 = 0x5200;
const REG_RDBAL: u32 = 0x2800;
const REG_RDBAH: u32 = 0x2804;
const REG_RDLEN: u32 = 0x2808;
const REG_RDH: u32 = 0x2810;
const REG_RDT: u32 = 0x2818;
const REG_TDBAL: u32 = 0x3800;
const REG_TDBAH: u32 = 0x3804;
const REG_TDLEN: u32 = 0x3808;
const REG_TDH: u32 = 0x3810;
const REG_TDT: u32 = 0x3818;
const REG_WINDOW_BYTES: u32 = 0x6000;
const RX_BUFFER_BYTES: usize = 2048;
const POLL_LIMIT: u32 = 1_000_000;
const RESET_BIT: u32 = 1 << 26;
const STATUS_LINK_UP: u32 = 1 << 1;
const RX_STATUS_DD: u8 = 1 << 0;
const RX_STATUS_EOP: u8 = 1 << 1;
const TX_STATUS_DD: u8 = 1 << 0;
const TX_STATUS_ERROR_MASK: u8 = (1 << 1) | (1 << 2) | (1 << 3);
const TX_CMD_EOP_IFCS_RS: u8 = 0x01 | 0x02 | 0x08;
const RCTL_EN: u32 = 1 << 1;
const RCTL_BAM: u32 = 1 << 15;
const RCTL_SECRC: u32 = 1 << 26;
const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;
const TCTL_CT: u32 = 0x0f << 4;
const TCTL_COLD: u32 = 0x40 << 12;
const PCI_COMMAND: u8 = 0x04;
const PCI_BAR0: u8 = 0x10;
const PCI_INTERRUPT_LINE_PIN: u8 = 0x3c;
const PCI_COMMAND_MEMORY: u16 = 1 << 1;
const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
const PCI_COMMAND_INTX_DISABLE: u16 = 1 << 10;
const RAH_ADDRESS_VALID: u32 = 1 << 31;
const ICR_RXDMT0: u32 = 1 << 4;
const ICR_RXO: u32 = 1 << 6;
const ICR_RXT0: u32 = 1 << 7;
const RX_INTERRUPT_CAUSES: u32 = ICR_RXDMT0 | ICR_RXO | ICR_RXT0;
const RX_INTERRUPT_MASK: u32 = RX_INTERRUPT_CAUSES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    UnsupportedPciDevice,
    UnsupportedPciClass,
    Config(pci::ConfigError),
    IoBarUnsupported,
    WideBarUnsupported,
    InvalidBar,
    MmioMapFailed,
    DmaAddressOutOfRange,
    ResetTimeout,
    InvalidMacAddress,
    InvalidInterruptRoute,
    NotInitialized,
    TxTimeout,
    TxDeviceError,
    RxDeviceError,
    MalformedDescriptor,
    Frame(FrameError),
    Ring(RingError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceInfo {
    pub pci: PciAddress,
    pub bar0: u32,
    pub bar0_size: u32,
    pub mac: [u8; 6],
    pub link_up: bool,
    pub irq_line: u8,
    pub irq_pin: u8,
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct TxDescriptor {
    address: u64,
    length: u16,
    checksum_offset: u8,
    command: u8,
    status: u8,
    checksum_start: u8,
    special: u16,
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct RxDescriptor {
    address: u64,
    length: u16,
    checksum: u16,
    status: u8,
    errors: u8,
    special: u16,
}

#[repr(C, align(128))]
struct TxDescriptorRing([TxDescriptor; E1000_RING_DESCRIPTORS]);

#[repr(C, align(128))]
struct RxDescriptorRing([RxDescriptor; E1000_RING_DESCRIPTORS]);

#[repr(C, align(16))]
struct DmaPacket([u8; MAX_ETHERNET_FRAME_BYTES]);

#[repr(C, align(16))]
struct DmaReceiveBuffer([u8; RX_BUFFER_BYTES]);

const EMPTY_TX_DESCRIPTOR: TxDescriptor = TxDescriptor {
    address: 0,
    length: 0,
    checksum_offset: 0,
    command: 0,
    status: 0,
    checksum_start: 0,
    special: 0,
};
const EMPTY_RX_DESCRIPTOR: RxDescriptor = RxDescriptor {
    address: 0,
    length: 0,
    checksum: 0,
    status: 0,
    errors: 0,
    special: 0,
};

static mut TX_DESCRIPTORS: TxDescriptorRing =
    TxDescriptorRing([EMPTY_TX_DESCRIPTOR; E1000_RING_DESCRIPTORS]);
static mut RX_DESCRIPTORS: RxDescriptorRing =
    RxDescriptorRing([EMPTY_RX_DESCRIPTOR; E1000_RING_DESCRIPTORS]);
static mut TX_BUFFERS: [DmaPacket; E1000_RING_DESCRIPTORS] =
    [const { DmaPacket([0; MAX_ETHERNET_FRAME_BYTES]) }; E1000_RING_DESCRIPTORS];
static mut RX_BUFFERS: [DmaReceiveBuffer; E1000_RING_DESCRIPTORS] =
    [const { DmaReceiveBuffer([0; RX_BUFFER_BYTES]) }; E1000_RING_DESCRIPTORS];

struct Driver {
    base: u64,
    info: DeviceInfo,
    tx_state: TxRingState<E1000_RING_DESCRIPTORS>,
    rx_next: usize,
    tx_packets: u64,
    rx_packets: u64,
    rx_errors: u64,
    tx_wraps: u32,
    rx_wraps: u32,
}

static mut DRIVER: MaybeUninit<Driver> = MaybeUninit::uninit();
static mut DRIVER_READY: bool = false;
static INTERRUPTS_ENABLED: AtomicBool = AtomicBool::new(false);
static RX_INTERRUPT_PENDING: AtomicBool = AtomicBool::new(false);
static IRQ_ENTRIES: AtomicU64 = AtomicU64::new(0);
static RX_IRQ_ENTRIES: AtomicU64 = AtomicU64::new(0);
static RX_DESCRIPTOR_READS: AtomicU64 = AtomicU64::new(0);
static RX_HLT_WAITS: AtomicU64 = AtomicU64::new(0);
static PIC_EOIS: AtomicU64 = AtomicU64::new(0);
#[cfg(northstar_fat16_boot)]
static RX_INTERRUPT_WAIT_SPINS: AtomicU64 = AtomicU64::new(0);

/// Enumerate the complete PCI mechanism-1 space and initialize the first
/// supported Intel 82540EM function, if present.
pub unsafe fn discover_and_initialize(
    map_mmio: fn(u64, u32) -> bool,
) -> (usize, Result<Option<DeviceInfo>, Error>) {
    let mut selected = None;
    let functions = pci::enumerate(
        |address, register| unsafe { pci::read_config(address, register).unwrap_or(u32::MAX) },
        |device| {
            if selected.is_none()
                && device.vendor_id == pci::E1000_VENDOR_ID
                && device.device_id == pci::E1000_82540EM_DEVICE_ID
            {
                selected = Some(device);
            }
        },
    );
    let result = match selected {
        Some(device) => unsafe { initialize(device, map_mmio).map(Some) },
        None => Ok(None),
    };
    (functions, result)
}

/// Find and initialize a supported QEMU-compatible e1000 function.
///
/// `map_mmio` must install a supervisor-only, uncached identity mapping for the
/// complete PCI BAR before the device registers are accessed.
pub unsafe fn initialize(
    device: PciDevice,
    map_mmio: fn(u64, u32) -> bool,
) -> Result<DeviceInfo, Error> {
    if device.vendor_id != pci::E1000_VENDOR_ID || device.device_id != pci::E1000_82540EM_DEVICE_ID
    {
        return Err(Error::UnsupportedPciDevice);
    }
    if device.class_code != pci::ETHERNET_CLASS_CODE {
        return Err(Error::UnsupportedPciClass);
    }

    let interrupt_route = read_config(device.address, PCI_INTERRUPT_LINE_PIN)?;
    let irq_line = interrupt_route as u8;
    let irq_pin = (interrupt_route >> 8) as u8;
    if !(3..=15).contains(&irq_line) || !(1..=4).contains(&irq_pin) {
        return Err(Error::InvalidInterruptRoute);
    }
    let _ = unsafe { pci::disable_message_signaled_interrupts(device.address) }
        .map_err(Error::Config)?;

    let (bar0, bar0_size, original_command) = unsafe { probe_bar0(device.address)? };
    if !map_mmio(bar0 as u64, bar0_size) {
        restore_command(device.address, original_command);
        return Err(Error::MmioMapFailed);
    }
    let enabled_command = (original_command | PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER)
        & !PCI_COMMAND_INTX_DISABLE;
    write_command(device.address, enabled_command)?;
    let command_after = read_config(device.address, PCI_COMMAND)? as u16;
    if command_after & (PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER)
        != (PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER)
        || command_after & PCI_COMMAND_INTX_DISABLE != 0
    {
        restore_command(device.address, original_command);
        return Err(Error::UnsupportedPciDevice);
    }

    let base = bar0 as u64;
    mmio_write(base, REG_IMC, u32::MAX);
    let _ = mmio_read(base, REG_ICR);
    mmio_write(base, REG_RCTL, 0);
    mmio_write(base, REG_TCTL, 0);
    let control = mmio_read(base, REG_CTRL);
    mmio_write(base, REG_CTRL, control | RESET_BIT);
    let mut reset_done = false;
    for _ in 0..POLL_LIMIT {
        if mmio_read(base, REG_CTRL) & RESET_BIT == 0 {
            reset_done = true;
            break;
        }
        core::hint::spin_loop();
    }
    if !reset_done {
        return Err(Error::ResetTimeout);
    }
    mmio_write(base, REG_IMC, u32::MAX);
    let _ = mmio_read(base, REG_ICR);

    let ral = mmio_read(base, REG_RAL0);
    let rah = mmio_read(base, REG_RAH0);
    let mac = [
        ral as u8,
        (ral >> 8) as u8,
        (ral >> 16) as u8,
        (ral >> 24) as u8,
        rah as u8,
        (rah >> 8) as u8,
    ];
    if rah & RAH_ADDRESS_VALID == 0 || mac == [0; 6] || mac == [0xff; 6] || mac[0] & 1 != 0 {
        return Err(Error::InvalidMacAddress);
    }

    unsafe { initialize_dma_rings(base)? };
    let link_up = mmio_read(base, REG_STATUS) & STATUS_LINK_UP != 0;
    let info = DeviceInfo {
        pci: device.address,
        bar0,
        bar0_size,
        mac,
        link_up,
        irq_line,
        irq_pin,
    };
    unsafe {
        addr_of_mut!(DRIVER).write(MaybeUninit::new(Driver {
            base,
            info,
            tx_state: TxRingState::new(),
            rx_next: 0,
            tx_packets: 0,
            rx_packets: 0,
            rx_errors: 0,
            tx_wraps: 0,
            rx_wraps: 0,
        }));
        addr_of_mut!(DRIVER_READY).write(true);
    }
    Ok(info)
}

unsafe fn probe_bar0(address: PciAddress) -> Result<(u32, u32, u16), Error> {
    let command = read_config(address, PCI_COMMAND)? as u16;
    write_command(
        address,
        command & !(PCI_COMMAND_MEMORY | PCI_COMMAND_BUS_MASTER),
    )?;
    let original_bar = read_config(address, PCI_BAR0)?;
    if original_bar & 1 != 0 {
        restore_command(address, command);
        return Err(Error::IoBarUnsupported);
    }
    if (original_bar >> 1) & 0x3 != 0 {
        restore_command(address, command);
        return Err(Error::WideBarUnsupported);
    }

    let probe_result = (|| {
        write_config(address, PCI_BAR0, u32::MAX)?;
        let mask = read_config(address, PCI_BAR0)? & 0xffff_fff0;
        write_config(address, PCI_BAR0, original_bar)?;
        let size = (!mask).wrapping_add(1);
        let base = original_bar & 0xffff_fff0;
        let end = (base as u64)
            .checked_add(size as u64)
            .ok_or(Error::InvalidBar)?;
        if mask == 0
            || !size.is_power_of_two()
            || size < REG_WINDOW_BYTES
            || size > 0x20_0000
            || base == 0
            || base & (size - 1) != 0
            || base < 0x4000_0000
            || end > 0x1_0000_0000
        {
            return Err(Error::InvalidBar);
        }
        Ok((base, size))
    })();
    // Always restore the assigned BAR and original command after a sizing probe.
    let _ = write_config(address, PCI_BAR0, original_bar);
    restore_command(address, command);
    let (base, size) = probe_result?;
    Ok((base, size, command))
}

unsafe fn initialize_dma_rings(base: u64) -> Result<(), Error> {
    let tx_desc = addr_of_mut!(TX_DESCRIPTORS.0).cast::<TxDescriptor>();
    let rx_desc = addr_of_mut!(RX_DESCRIPTORS.0).cast::<RxDescriptor>();
    let tx_buffers = addr_of_mut!(TX_BUFFERS).cast::<DmaPacket>();
    let rx_buffers = addr_of_mut!(RX_BUFFERS).cast::<DmaReceiveBuffer>();
    let tx_desc_address = tx_desc as u64;
    let rx_desc_address = rx_desc as u64;
    if tx_desc_address & 0x7f != 0
        || rx_desc_address & 0x7f != 0
        || !dma_range_valid(tx_desc_address, core::mem::size_of::<TxDescriptorRing>())
        || !dma_range_valid(rx_desc_address, core::mem::size_of::<RxDescriptorRing>())
        || !dma_range_valid(
            tx_buffers as u64,
            core::mem::size_of::<[DmaPacket; E1000_RING_DESCRIPTORS]>(),
        )
        || !dma_range_valid(
            rx_buffers as u64,
            core::mem::size_of::<[DmaReceiveBuffer; E1000_RING_DESCRIPTORS]>(),
        )
    {
        return Err(Error::DmaAddressOutOfRange);
    }
    for index in 0..E1000_RING_DESCRIPTORS {
        let tx = unsafe { tx_desc.add(index) };
        let rx = unsafe { rx_desc.add(index) };
        let tx_buffer = unsafe { tx_buffers.add(index) } as u64;
        let rx_buffer = unsafe { rx_buffers.add(index) } as u64;
        if tx_buffer > u32::MAX as u64 || rx_buffer > u32::MAX as u64 {
            return Err(Error::DmaAddressOutOfRange);
        }
        unsafe {
            write_volatile(addr_of_mut!((*tx).address), tx_buffer);
            write_volatile(addr_of_mut!((*tx).length), 0);
            write_volatile(addr_of_mut!((*tx).checksum_offset), 0);
            write_volatile(addr_of_mut!((*tx).command), 0);
            write_volatile(addr_of_mut!((*tx).status), TX_STATUS_DD);
            write_volatile(addr_of_mut!((*tx).checksum_start), 0);
            write_volatile(addr_of_mut!((*tx).special), 0);
            write_volatile(addr_of_mut!((*rx).address), rx_buffer);
            write_volatile(addr_of_mut!((*rx).length), 0);
            write_volatile(addr_of_mut!((*rx).checksum), 0);
            write_volatile(addr_of_mut!((*rx).status), 0);
            write_volatile(addr_of_mut!((*rx).errors), 0);
            write_volatile(addr_of_mut!((*rx).special), 0);
        }
    }

    let tx_bytes = (E1000_RING_DESCRIPTORS * core::mem::size_of::<TxDescriptor>()) as u32;
    let rx_bytes = (E1000_RING_DESCRIPTORS * core::mem::size_of::<RxDescriptor>()) as u32;
    mmio_write(base, REG_RCTL, 0);
    mmio_write(base, REG_TCTL, 0);
    mmio_write(base, REG_TDBAL, tx_desc_address as u32);
    mmio_write(base, REG_TDBAH, (tx_desc_address >> 32) as u32);
    mmio_write(base, REG_TDLEN, tx_bytes);
    mmio_write(base, REG_TDH, 0);
    mmio_write(base, REG_TDT, 0);
    mmio_write(base, REG_RDBAL, rx_desc_address as u32);
    mmio_write(base, REG_RDBAH, (rx_desc_address >> 32) as u32);
    mmio_write(base, REG_RDLEN, rx_bytes);
    mmio_write(base, REG_RDH, 0);
    mmio_write(base, REG_RDT, (E1000_RING_DESCRIPTORS - 1) as u32);
    for index in 0..128u32 {
        mmio_write(base, REG_MTA + index * 4, 0);
    }
    mmio_write(base, REG_TIPG, 0x0060_200a);
    mmio_write(base, REG_TCTL, TCTL_EN | TCTL_PSP | TCTL_CT | TCTL_COLD);
    mmio_write(base, REG_RCTL, RCTL_EN | RCTL_BAM | RCTL_SECRC);
    fence(Ordering::SeqCst);
    let _ = mmio_read(base, REG_STATUS);
    Ok(())
}

fn dma_range_valid(address: u64, bytes: usize) -> bool {
    let Some(end) = address.checked_add(bytes as u64) else {
        return false;
    };
    address >= 0x1_0000 && address < 0x4000_0000 && end <= 0x4000_0000 && end <= 0x1_0000_0000
}

/// Queue one complete Ethernet frame (without FCS) for transmission.
pub fn send_frame(frame: &[u8]) -> Result<(), Error> {
    parse_ethernet_header(frame).map_err(Error::Frame)?;
    if !unsafe { addr_of!(DRIVER_READY).read() } {
        return Err(Error::NotInitialized);
    }
    let driver =
        unsafe { addr_of_mut!(DRIVER).cast::<Driver>().as_mut() }.ok_or(Error::NotInitialized)?;
    let index = driver.tx_state.next_index().ok_or(Error::NotInitialized)?;
    if driver.tx_state.is_busy(index).map_err(Error::Ring)? {
        let descriptor = unsafe {
            addr_of_mut!(TX_DESCRIPTORS)
                .cast::<TxDescriptor>()
                .add(index)
        };
        let mut completed = false;
        let mut status = 0u8;
        for _ in 0..POLL_LIMIT {
            status = unsafe { read_volatile(addr_of!((*descriptor).status)) };
            if status & TX_STATUS_DD != 0 {
                completed = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !completed {
            return Err(Error::TxTimeout);
        }
        driver.tx_state.complete(index).map_err(Error::Ring)?;
        if status & TX_STATUS_ERROR_MASK != 0 {
            return Err(Error::TxDeviceError);
        }
    }
    let reserved = driver.tx_state.reserve().map_err(Error::Ring)?;
    if reserved != index {
        return Err(Error::Ring(RingError::IndexOutOfRange));
    }

    let buffer = unsafe {
        addr_of_mut!(TX_BUFFERS)
            .cast::<DmaPacket>()
            .add(index)
            .cast::<u8>()
    };
    unsafe { copy_nonoverlapping(frame.as_ptr(), buffer, frame.len()) };
    let descriptor = unsafe {
        addr_of_mut!(TX_DESCRIPTORS)
            .cast::<TxDescriptor>()
            .add(index)
    };
    unsafe {
        write_volatile(addr_of_mut!((*descriptor).address), buffer as u64);
        write_volatile(addr_of_mut!((*descriptor).length), frame.len() as u16);
        write_volatile(addr_of_mut!((*descriptor).checksum_offset), 0);
        write_volatile(addr_of_mut!((*descriptor).checksum_start), 0);
        write_volatile(addr_of_mut!((*descriptor).special), 0);
        write_volatile(addr_of_mut!((*descriptor).status), 0);
        write_volatile(addr_of_mut!((*descriptor).command), TX_CMD_EOP_IFCS_RS);
    }
    fence(Ordering::SeqCst);
    let next = (index + 1) % E1000_RING_DESCRIPTORS;
    mmio_write(driver.base, REG_TDT, next as u32);
    driver.tx_packets = driver.tx_packets.saturating_add(1);
    if next == 0 {
        driver.tx_wraps = driver.tx_wraps.saturating_add(1);
    }
    Ok(())
}

/// Consume at most one event-gated RX descriptor. Invalid/error frames are
/// recycled and returned as an explicit error; valid bytes are copied out first.
pub fn receive_frame(output: &mut [u8]) -> Result<Option<usize>, Error> {
    service_interrupt_window();
    if !unsafe { addr_of!(DRIVER_READY).read() } {
        return Err(Error::NotInitialized);
    }
    if !RX_INTERRUPT_PENDING.swap(false, Ordering::AcqRel) {
        return Ok(None);
    }
    let driver =
        unsafe { addr_of_mut!(DRIVER).cast::<Driver>().as_mut() }.ok_or(Error::NotInitialized)?;
    let index = driver.rx_next;
    if index >= E1000_RING_DESCRIPTORS {
        return Err(Error::Ring(RingError::IndexOutOfRange));
    }
    let descriptor = unsafe {
        addr_of_mut!(RX_DESCRIPTORS)
            .cast::<RxDescriptor>()
            .add(index)
    };
    RX_DESCRIPTOR_READS.fetch_add(1, Ordering::Relaxed);
    let status = unsafe { read_volatile(addr_of!((*descriptor).status)) };
    if status & RX_STATUS_DD == 0 {
        return Ok(None);
    }
    // Keep the worker eligible to drain the next completed descriptor. Clearing
    // pending before reading DD ensures an IRQ arriving during the check cannot
    // be overwritten by a later false store.
    RX_INTERRUPT_PENDING.store(true, Ordering::Release);
    let length = unsafe { read_volatile(addr_of!((*descriptor).length)) } as usize;
    let errors = unsafe { read_volatile(addr_of!((*descriptor).errors)) };
    let mut result = if errors != 0 || status & RX_STATUS_EOP == 0 {
        Err(Error::RxDeviceError)
    } else if length > RX_BUFFER_BYTES || length > MAX_ETHERNET_FRAME_BYTES {
        Err(Error::Frame(FrameError::Oversize))
    } else if output.len() < length {
        Err(Error::Frame(FrameError::DestinationBufferTooSmall))
    } else {
        let buffer = unsafe {
            addr_of!(RX_BUFFERS)
                .cast::<DmaReceiveBuffer>()
                .add(index)
                .cast::<u8>()
        };
        unsafe { copy_nonoverlapping(buffer, output.as_mut_ptr(), length) };
        parse_ethernet_header(&output[..length])
            .map(|_| Some(length))
            .map_err(Error::Frame)
    };
    unsafe { recycle_rx_descriptor(driver.base, descriptor, index) };
    driver.rx_next = if index + 1 == E1000_RING_DESCRIPTORS {
        driver.rx_wraps = driver.rx_wraps.saturating_add(1);
        0
    } else {
        index + 1
    };
    match result {
        Ok(Some(length)) => {
            driver.rx_packets = driver.rx_packets.saturating_add(1);
            Ok(Some(length))
        }
        Ok(None) => Ok(None),
        Err(error) => {
            driver.rx_errors = driver.rx_errors.saturating_add(1);
            result = Err(error);
            result
        }
    }
}

unsafe fn recycle_rx_descriptor(base: u64, descriptor: *mut RxDescriptor, index: usize) {
    unsafe {
        write_volatile(addr_of_mut!((*descriptor).length), 0);
        write_volatile(addr_of_mut!((*descriptor).checksum), 0);
        write_volatile(addr_of_mut!((*descriptor).errors), 0);
        write_volatile(addr_of_mut!((*descriptor).status), 0);
    }
    fence(Ordering::SeqCst);
    mmio_write(base, REG_RDT, index as u32);
}

/// Wait for every queued TX descriptor to report DD before a test kernel exits.
pub fn drain_tx() -> Result<(), Error> {
    if !unsafe { addr_of!(DRIVER_READY).read() } {
        return Err(Error::NotInitialized);
    }
    let driver =
        unsafe { addr_of_mut!(DRIVER).cast::<Driver>().as_mut() }.ok_or(Error::NotInitialized)?;
    for index in 0..E1000_RING_DESCRIPTORS {
        if !driver.tx_state.is_busy(index).map_err(Error::Ring)? {
            continue;
        }
        let descriptor = unsafe {
            addr_of_mut!(TX_DESCRIPTORS)
                .cast::<TxDescriptor>()
                .add(index)
        };
        let mut status = 0u8;
        let mut completed = false;
        for _ in 0..POLL_LIMIT {
            status = unsafe { read_volatile(addr_of!((*descriptor).status)) };
            if status & TX_STATUS_DD != 0 {
                completed = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !completed {
            return Err(Error::TxTimeout);
        }
        driver.tx_state.complete(index).map_err(Error::Ring)?;
        if status & TX_STATUS_ERROR_MASK != 0 {
            return Err(Error::TxDeviceError);
        }
    }
    Ok(())
}

pub fn device_info() -> Result<DeviceInfo, Error> {
    if !unsafe { addr_of!(DRIVER_READY).read() } {
        return Err(Error::NotInitialized);
    }
    unsafe { addr_of!(DRIVER).cast::<Driver>().as_ref() }
        .map(|driver| driver.info)
        .ok_or(Error::NotInitialized)
}

pub fn counters() -> Result<(u64, u64, u64, u32, u32), Error> {
    if !unsafe { addr_of!(DRIVER_READY).read() } {
        return Err(Error::NotInitialized);
    }
    unsafe { addr_of!(DRIVER).cast::<Driver>().as_ref() }
        .map(|driver| {
            (
                driver.tx_packets,
                driver.rx_packets,
                driver.rx_errors,
                driver.tx_wraps,
                driver.rx_wraps,
            )
        })
        .ok_or(Error::NotInitialized)
}

pub fn rx_debug_state() -> Result<(u32, u32, u32, u32, u8, u16), Error> {
    if !unsafe { addr_of!(DRIVER_READY).read() } {
        return Err(Error::NotInitialized);
    }
    let driver =
        unsafe { addr_of!(DRIVER).cast::<Driver>().as_ref() }.ok_or(Error::NotInitialized)?;
    let descriptor = addr_of!(RX_DESCRIPTORS).cast::<RxDescriptor>();
    Ok((
        mmio_read(driver.base, REG_RCTL),
        mmio_read(driver.base, REG_RDH),
        mmio_read(driver.base, REG_RDT),
        mmio_read(driver.base, REG_RDBAL),
        unsafe { read_volatile(addr_of!((*descriptor).status)) },
        unsafe { read_volatile(addr_of!((*descriptor).length)) },
    ))
}

/// Enable legacy PCI INTx only after the IDT and PIC route have been installed.
pub fn enable_interrupts() -> Result<(), Error> {
    if !unsafe { addr_of!(DRIVER_READY).read() } {
        return Err(Error::NotInitialized);
    }
    let driver =
        unsafe { addr_of!(DRIVER).cast::<Driver>().as_ref() }.ok_or(Error::NotInitialized)?;
    mmio_write(driver.base, REG_IMC, u32::MAX);
    let causes = mmio_read(driver.base, REG_ICR);
    let descriptors = addr_of!(RX_DESCRIPTORS).cast::<RxDescriptor>();
    let mut rx_pending = causes & RX_INTERRUPT_CAUSES != 0;
    for offset in 0..E1000_RING_DESCRIPTORS {
        let index = (driver.rx_next + offset) % E1000_RING_DESCRIPTORS;
        let descriptor = unsafe { descriptors.add(index) };
        if unsafe { read_volatile(addr_of!((*descriptor).status)) } & RX_STATUS_DD != 0 {
            rx_pending = true;
            break;
        }
    }
    RX_INTERRUPT_PENDING.store(rx_pending, Ordering::Release);

    let command = read_config(driver.info.pci, PCI_COMMAND)? as u16;
    write_command(driver.info.pci, command & !PCI_COMMAND_INTX_DISABLE)?;
    if read_config(driver.info.pci, PCI_COMMAND)? as u16 & PCI_COMMAND_INTX_DISABLE != 0 {
        return Err(Error::UnsupportedPciDevice);
    }
    INTERRUPTS_ENABLED.store(true, Ordering::Release);
    mmio_write(driver.base, REG_IMS, RX_INTERRUPT_MASK);
    let _ = mmio_read(driver.base, REG_STATUS);
    Ok(())
}

pub fn interrupt_line() -> Option<u8> {
    if !unsafe { addr_of!(DRIVER_READY).read() } {
        return None;
    }
    unsafe { addr_of!(DRIVER).cast::<Driver>().as_ref() }.map(|driver| driver.info.irq_line)
}

/// Minimal hard-IRQ top half: read-to-clear ICR and publish bounded RX work.
pub fn handle_interrupt() -> u32 {
    if !INTERRUPTS_ENABLED.load(Ordering::Acquire) || !unsafe { addr_of!(DRIVER_READY).read() } {
        return 0;
    }
    let Some(driver) = (unsafe { addr_of!(DRIVER).cast::<Driver>().as_ref() }) else {
        return 0;
    };
    let causes = mmio_read(driver.base, REG_ICR);
    IRQ_ENTRIES.fetch_add(1, Ordering::Relaxed);
    if causes & RX_INTERRUPT_CAUSES != 0 {
        RX_IRQ_ENTRIES.fetch_add(1, Ordering::Relaxed);
        RX_INTERRUPT_PENDING.store(true, Ordering::Release);
    }
    causes
}

/// Snapshot top-half, PIC EOI, idle-wait, and descriptor-read evidence.
pub fn interrupt_counters() -> (u64, u64, u64, u64, u64) {
    (
        IRQ_ENTRIES.load(Ordering::Relaxed),
        RX_IRQ_ENTRIES.load(Ordering::Relaxed),
        RX_DESCRIPTOR_READS.load(Ordering::Relaxed),
        RX_HLT_WAITS.load(Ordering::Relaxed),
        PIC_EOIS.load(Ordering::Relaxed),
    )
}

pub fn note_pic_eoi() {
    PIC_EOIS.fetch_add(1, Ordering::Relaxed);
}

pub fn note_idle_hlt() {
    RX_HLT_WAITS.fetch_add(1, Ordering::Relaxed);
}

/// Allow bounded polling callers to receive device IRQs between iterations.
/// The PIT is masked only during the short IRQ-enabled window so the existing
/// poll-count and TCP timer behavior stays deterministic during synchronous calls.
pub fn service_interrupt_window() {
    if !INTERRUPTS_ENABLED.load(Ordering::Acquire) {
        return;
    }
    let flags: u64;
    unsafe {
        core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(nomem, preserves_flags));
        if flags & (1 << 9) == 0 {
            #[cfg(northstar_fat16_boot)]
            {
                if RX_INTERRUPT_PENDING.load(Ordering::Acquire) {
                    RX_INTERRUPT_WAIT_SPINS.store(0, Ordering::Relaxed);
                    return;
                }
                let spins = RX_INTERRUPT_WAIT_SPINS.fetch_add(1, Ordering::Relaxed);
                if spins & 0x7fff == 0x7fff {
                    let master_mask = crate::port_in(0x21);
                    crate::port_out(0x21, master_mask | 0x01);
                    core::arch::asm!("sti", options(nomem, nostack));
                    for _ in 0..4_096 {
                        core::hint::spin_loop();
                    }
                    core::arch::asm!("cli", options(nomem, nostack));
                    crate::port_out(0x21, master_mask);
                    return;
                }
            }
            #[cfg(not(northstar_fat16_boot))]
            {
                core::arch::asm!("sti", "pause", "cli", options(nomem, nostack));
            }
        }
    }
}

/// Wait at most `max_windows` interrupt windows for an RX event.
pub fn wait_for_rx_event(max_windows: u32) -> bool {
    for _ in 0..max_windows {
        if RX_INTERRUPT_PENDING.load(Ordering::Acquire) {
            return true;
        }
        service_interrupt_window();
        core::hint::spin_loop();
    }
    RX_INTERRUPT_PENDING.load(Ordering::Acquire)
}

fn read_config(address: PciAddress, register: u8) -> Result<u32, Error> {
    unsafe { pci::read_config(address, register) }.map_err(Error::Config)
}

fn write_config(address: PciAddress, register: u8, value: u32) -> Result<(), Error> {
    unsafe { pci::write_config(address, register, value) }.map_err(Error::Config)
}

fn write_command(address: PciAddress, command: u16) -> Result<(), Error> {
    write_config(address, PCI_COMMAND, command as u32)
}

fn restore_command(address: PciAddress, command: u16) {
    let _ = write_command(address, command);
}

fn mmio_read(base: u64, offset: u32) -> u32 {
    unsafe { read_volatile((base + offset as u64) as *const u32) }
}

fn mmio_write(base: u64, offset: u32, value: u32) {
    unsafe { write_volatile((base + offset as u64) as *mut u32, value) };
}

pub fn error_name(error: Error) -> &'static [u8] {
    match error {
        Error::UnsupportedPciDevice => b"unsupported_pci_device",
        Error::UnsupportedPciClass => b"unsupported_pci_class",
        Error::Config(_) => b"pci_config",
        Error::IoBarUnsupported => b"io_bar_unsupported",
        Error::WideBarUnsupported => b"wide_bar_unsupported",
        Error::InvalidBar => b"invalid_bar",
        Error::MmioMapFailed => b"mmio_map_failed",
        Error::DmaAddressOutOfRange => b"dma_address_out_of_range",
        Error::ResetTimeout => b"reset_timeout",
        Error::InvalidMacAddress => b"invalid_mac_address",
        Error::InvalidInterruptRoute => b"invalid_interrupt_route",
        Error::NotInitialized => b"not_initialized",
        Error::TxTimeout => b"tx_timeout",
        Error::TxDeviceError => b"tx_device_error",
        Error::RxDeviceError => b"rx_device_error",
        Error::MalformedDescriptor => b"malformed_descriptor",
        Error::Frame(FrameError::TruncatedHeader) => b"truncated_ethernet_header",
        Error::Frame(FrameError::Oversize) => b"oversize_ethernet_frame",
        Error::Frame(FrameError::DestinationBufferTooSmall) => b"rx_buffer_too_small",
        Error::Ring(RingError::ZeroCapacity) => b"zero_ring_capacity",
        Error::Ring(RingError::Full) => b"tx_ring_full",
        Error::Ring(RingError::IndexOutOfRange) => b"ring_index_out_of_range",
        Error::Ring(RingError::NotInFlight) => b"descriptor_not_in_flight",
    }
}
