use core::arch::asm;
use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

const DATA_PORT: u16 = 0x1f0;
const ERROR_PORT: u16 = 0x1f1;
const SECTOR_COUNT_PORT: u16 = 0x1f2;
const LBA_LOW_PORT: u16 = 0x1f3;
const LBA_MID_PORT: u16 = 0x1f4;
const LBA_HIGH_PORT: u16 = 0x1f5;
const DRIVE_HEAD_PORT: u16 = 0x1f6;
const STATUS_COMMAND_PORT: u16 = 0x1f7;
const ALT_STATUS_CONTROL_PORT: u16 = 0x3f6;
const PIC_MASTER_MASK_PORT: u16 = 0x21;
const CONTROL_NIEN: u8 = 1 << 1;

const STATUS_BSY: u8 = 1 << 7;
const STATUS_DRDY: u8 = 1 << 6;
const STATUS_DF: u8 = 1 << 5;
const STATUS_DRQ: u8 = 1 << 3;
const STATUS_ERR: u8 = 1;

const COMMAND_IDENTIFY: u8 = 0xec;
const COMMAND_READ_SECTORS: u8 = 0x20;
const COMMAND_WRITE_SECTORS: u8 = 0x30;
const COMMAND_FLUSH_CACHE: u8 = 0xe7;
const WORDS_PER_SECTOR: usize = 256;
const SECTOR_SIZE: usize = WORDS_PER_SECTOR * 2;
const MAX_SECTORS_PER_COMMAND: u32 = 256;
const LBA28_SECTOR_LIMIT: u32 = 1 << 28;
const LBA28_MAX: u32 = LBA28_SECTOR_LIMIT - 1;
const MAX_STATUS_POLLS: usize = 1_000_000;
const MAX_IRQ_POLLS: usize = 1_000_000;
const INTERRUPT_FLAG: usize = 1 << 9;
const PIC_SLAVE_MASK_PORT: u16 = 0xa1;
const PIC_CASCADE_IRQ2_MASK: u8 = 1 << 2;
const PIC_IRQ0_MASK: u8 = 1;
const PIC_ATA_IRQ14_MASK: u8 = 1 << 6;

static ATA_COMMAND_LOCK: AtomicBool = AtomicBool::new(false);
static ATA_TRANSACTION_ACTIVE: AtomicBool = AtomicBool::new(false);
static ATA_INTERRUPTS_ENABLED: AtomicBool = AtomicBool::new(false);
static ATA_IOAPIC_ROUTE_ENABLED: AtomicBool = AtomicBool::new(false);
static ATA_IRQ_SEQUENCE: AtomicU32 = AtomicU32::new(0);
static ATA_IRQ_STATUS: AtomicU8 = AtomicU8::new(0);
static ATA_IRQ_ERROR: AtomicU8 = AtomicU8::new(0);
static ATA_IRQ_ENTRIES: AtomicU32 = AtomicU32::new(0);
static ATA_IRQ_WAITS: AtomicU32 = AtomicU32::new(0);
static ATA_IRQ_WAIT_SUCCESSES: AtomicU32 = AtomicU32::new(0);
static ATA_IRQ_ERROR_RETURNS: AtomicU32 = AtomicU32::new(0);
static ATA_IRQ_TIMEOUTS: AtomicU32 = AtomicU32::new(0);
static mut PRIMARY_MASTER_SECTORS: u32 = 0;
static mut PRIMARY_MASTER_FLUSH_SUPPORTED: bool = false;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WaitPhase {
    IdentifyReady,
    IdentifyData,
    IdentifyComplete,
    CommandReady,
    ReadData,
    ReadComplete,
    WriteData,
    WriteComplete,
    FlushComplete,
}

impl WaitPhase {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::IdentifyReady => "identify_ready",
            Self::IdentifyData => "identify_data",
            Self::IdentifyComplete => "identify_complete",
            Self::CommandReady => "command_ready",
            Self::ReadData => "read_data",
            Self::ReadComplete => "read_complete",
            Self::WriteData => "write_data",
            Self::WriteComplete => "write_complete",
            Self::FlushComplete => "flush_complete",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StatusCondition {
    Ready,
    DataRequest,
    CommandComplete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AtaError {
    NotInitialized,
    NoDevice,
    Timeout(WaitPhase),
    DeviceError { status: u8, error: u8 },
    DeviceFault { status: u8 },
    InterruptsNotEnabled,
    Lba28Range,
    OutOfRange { lba: u32, sector_count: u32 },
    InvalidTransferLength,
    TooManySectors,
    LbaNotSupported,
    InvalidCapacity,
    FlushNotSupported,
}

impl AtaError {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NotInitialized => "not_initialized",
            Self::NoDevice => "no_device",
            Self::Timeout(_) => "timeout",
            Self::DeviceError { .. } => "device_error",
            Self::DeviceFault { .. } => "device_fault",
            Self::InterruptsNotEnabled => "interrupts_not_enabled",
            Self::Lba28Range => "lba28_range",
            Self::OutOfRange { .. } => "out_of_range",
            Self::InvalidTransferLength => "invalid_transfer_length",
            Self::TooManySectors => "too_many_sectors",
            Self::LbaNotSupported => "lba_not_supported",
            Self::InvalidCapacity => "invalid_capacity",
            Self::FlushNotSupported => "flush_not_supported",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DeviceInfo {
    pub(crate) sector_count: u32,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct IrqStats {
    pub(crate) entries: u32,
    pub(crate) waits: u32,
    pub(crate) wait_successes: u32,
    pub(crate) error_returns: u32,
    pub(crate) timeouts: u32,
}

struct InterruptSpinGuard {
    restore_interrupts: bool,
    manage_pic_masks: bool,
    restore_pic_master_mask: u8,
    restore_pic_slave_mask: u8,
}

impl InterruptSpinGuard {
    fn acquire() -> Self {
        let flags: usize;
        unsafe {
            asm!("pushfq", "pop {}", out(reg) flags, options(nomem, preserves_flags));
            asm!("cli", options(nomem, nostack));
        }
        while ATA_COMMAND_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spin_loop();
        }
        let restore_pic_master_mask = port_read_u8(PIC_MASTER_MASK_PORT);
        let restore_pic_slave_mask = port_read_u8(PIC_SLAVE_MASK_PORT);
        let manage_pic_masks = !ATA_IOAPIC_ROUTE_ENABLED.load(Ordering::Acquire);
        if manage_pic_masks {
            port_write_u8(
                PIC_SLAVE_MASK_PORT,
                restore_pic_slave_mask & !PIC_ATA_IRQ14_MASK,
            );
            port_write_u8(
                PIC_MASTER_MASK_PORT,
                (restore_pic_master_mask | PIC_IRQ0_MASK) & !PIC_CASCADE_IRQ2_MASK,
            );
        }
        ATA_TRANSACTION_ACTIVE.store(true, Ordering::Release);
        Self {
            restore_interrupts: flags & INTERRUPT_FLAG != 0,
            manage_pic_masks,
            restore_pic_master_mask,
            restore_pic_slave_mask,
        }
    }
}

impl Drop for InterruptSpinGuard {
    fn drop(&mut self) {
        ATA_TRANSACTION_ACTIVE.store(false, Ordering::Release);
        if self.manage_pic_masks {
            port_write_u8(PIC_SLAVE_MASK_PORT, self.restore_pic_slave_mask);
            port_write_u8(PIC_MASTER_MASK_PORT, self.restore_pic_master_mask);
        }
        ATA_COMMAND_LOCK.store(false, Ordering::Release);
        if self.restore_interrupts {
            unsafe { asm!("sti", options(nomem, nostack)) };
        }
    }
}

#[inline]
fn port_read_u8(port: u16) -> u8 {
    let value: u8;
    unsafe {
        asm!(
            "in al, dx",
            in("dx") port,
            out("al") value,
            options(nostack, preserves_flags)
        );
    }
    value
}

#[inline]
fn port_write_u8(port: u16, value: u8) {
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nostack, preserves_flags)
        );
    }
}

#[inline]
fn port_read_u16(port: u16) -> u16 {
    let value: u16;
    unsafe {
        asm!(
            "in ax, dx",
            in("dx") port,
            out("ax") value,
            options(nostack, preserves_flags)
        );
    }
    value
}

#[inline]
fn port_write_u16(port: u16, value: u16) {
    unsafe {
        asm!(
            "out dx, ax",
            in("dx") port,
            in("ax") value,
            options(nostack, preserves_flags)
        );
    }
}

fn io_delay_400ns() {
    for _ in 0..4 {
        let _ = port_read_u8(ALT_STATUS_CONTROL_PORT);
    }
}

fn irq_status_result(
    status: u8,
    error: u8,
    condition: StatusCondition,
) -> Result<Option<u8>, AtaError> {
    if status == 0 || status == u8::MAX {
        return Err(AtaError::NoDevice);
    }
    if status & STATUS_BSY != 0 {
        return Ok(None);
    }
    if status & STATUS_ERR != 0 {
        return Err(AtaError::DeviceError { status, error });
    }
    if status & STATUS_DF != 0 {
        return Err(AtaError::DeviceFault { status });
    }
    let condition_met = match condition {
        StatusCondition::Ready => status & STATUS_DRDY != 0 && status & STATUS_DRQ == 0,
        StatusCondition::DataRequest => status & STATUS_DRQ != 0,
        StatusCondition::CommandComplete => status & STATUS_DRQ == 0,
    };
    Ok(condition_met.then_some(status))
}

fn wait_irq_with(
    mut read_irq: impl FnMut() -> Option<(u8, u8)>,
    phase: WaitPhase,
    condition: StatusCondition,
) -> Result<u8, AtaError> {
    for _ in 0..MAX_IRQ_POLLS {
        if let Some((status, error)) = read_irq() {
            if let Some(status) = irq_status_result(status, error, condition)? {
                return Ok(status);
            }
        }
        spin_loop();
    }
    Err(AtaError::Timeout(phase))
}

fn wait_status_with(
    mut read_status: impl FnMut() -> u8,
    mut read_error: impl FnMut() -> u8,
    phase: WaitPhase,
    condition: StatusCondition,
) -> Result<u8, AtaError> {
    for _ in 0..MAX_STATUS_POLLS {
        let status = read_status();
        if status == 0 || status == u8::MAX {
            return Err(AtaError::NoDevice);
        }
        if status & STATUS_BSY != 0 {
            spin_loop();
            continue;
        }
        if status & STATUS_ERR != 0 {
            return Err(AtaError::DeviceError {
                status,
                error: read_error(),
            });
        }
        if status & STATUS_DF != 0 {
            return Err(AtaError::DeviceFault { status });
        }
        let condition_met = match condition {
            StatusCondition::Ready => status & STATUS_DRDY != 0 && status & STATUS_DRQ == 0,
            StatusCondition::DataRequest => status & STATUS_DRQ != 0,
            StatusCondition::CommandComplete => status & STATUS_DRQ == 0,
        };
        if condition_met {
            return Ok(status);
        }
        spin_loop();
    }
    Err(AtaError::Timeout(phase))
}

fn wait_status(phase: WaitPhase, condition: StatusCondition) -> Result<u8, AtaError> {
    wait_status_with(
        || port_read_u8(ALT_STATUS_CONTROL_PORT),
        || port_read_u8(ERROR_PORT),
        phase,
        condition,
    )
}

fn wait_irq_after(
    sequence_before_command: u32,
    phase: WaitPhase,
    condition: StatusCondition,
) -> Result<u8, AtaError> {
    ATA_IRQ_WAITS.fetch_add(1, Ordering::Relaxed);
    let mut seen_sequence = sequence_before_command;
    unsafe { asm!("sti", options(nomem, nostack)) };
    let result = wait_irq_with(
        || {
            let sequence = ATA_IRQ_SEQUENCE.load(Ordering::Acquire);
            if sequence != seen_sequence {
                seen_sequence = sequence;
                Some((
                    ATA_IRQ_STATUS.load(Ordering::Relaxed),
                    ATA_IRQ_ERROR.load(Ordering::Relaxed),
                ))
            } else {
                None
            }
        },
        phase,
        condition,
    );
    unsafe { asm!("cli", options(nomem, nostack)) };
    match result {
        Ok(status) => {
            ATA_IRQ_WAIT_SUCCESSES.fetch_add(1, Ordering::Relaxed);
            Ok(status)
        }
        Err(error @ (AtaError::DeviceError { .. } | AtaError::DeviceFault { .. })) => {
            ATA_IRQ_ERROR_RETURNS.fetch_add(1, Ordering::Relaxed);
            Err(error)
        }
        Err(error @ AtaError::Timeout(_)) => {
            ATA_IRQ_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
            Err(error)
        }
        Err(error) => Err(error),
    }
}

/// Select the controller used by primary-master IRQ14 before ATA I/O begins.
pub(crate) fn set_ioapic_route_enabled(enabled: bool) {
    ATA_IOAPIC_ROUTE_ENABLED.store(enabled, Ordering::Release);
}

/// Enable primary-master IRQ delivery after IDT vector 46 and its route are installed.
pub(crate) fn enable_interrupts() {
    let _guard = InterruptSpinGuard::acquire();
    port_write_u8(ALT_STATUS_CONTROL_PORT, CONTROL_NIEN);
    io_delay_400ns();
    let _ = port_read_u8(STATUS_COMMAND_PORT);
    port_write_u8(ALT_STATUS_CONTROL_PORT, 0);
    io_delay_400ns();
    ATA_INTERRUPTS_ENABLED.store(true, Ordering::Release);
}

/// Minimal ATA IRQ top half: acknowledge Status/Error and publish one bounded event.
pub(crate) fn handle_interrupt() {
    let status = port_read_u8(STATUS_COMMAND_PORT);
    ATA_IRQ_ENTRIES.fetch_add(1, Ordering::Relaxed);
    if ATA_TRANSACTION_ACTIVE.load(Ordering::Acquire) {
        let error = if status & STATUS_ERR != 0 {
            port_read_u8(ERROR_PORT)
        } else {
            0
        };
        ATA_IRQ_STATUS.store(status, Ordering::Relaxed);
        ATA_IRQ_ERROR.store(error, Ordering::Relaxed);
        ATA_IRQ_SEQUENCE.fetch_add(1, Ordering::Release);
    }
}

pub(crate) fn irq_stats() -> IrqStats {
    IrqStats {
        entries: ATA_IRQ_ENTRIES.load(Ordering::Relaxed),
        waits: ATA_IRQ_WAITS.load(Ordering::Relaxed),
        wait_successes: ATA_IRQ_WAIT_SUCCESSES.load(Ordering::Relaxed),
        error_returns: ATA_IRQ_ERROR_RETURNS.load(Ordering::Relaxed),
        timeouts: ATA_IRQ_TIMEOUTS.load(Ordering::Relaxed),
    }
}

#[link_section = ".northstar.ata.pio.validate"]
#[inline(never)]
fn validate_lba(lba: u32, sector_count: u32) -> Result<(), AtaError> {
    validate_lba_range(lba, 1, sector_count)
}

#[link_section = ".northstar.ata.pio.transfer"]
#[inline(never)]
fn transfer_sector_count(byte_length: usize) -> Result<u32, AtaError> {
    if byte_length == 0 || byte_length % SECTOR_SIZE != 0 {
        return Err(AtaError::InvalidTransferLength);
    }
    let sector_count = byte_length / SECTOR_SIZE;
    if sector_count > MAX_SECTORS_PER_COMMAND as usize {
        return Err(AtaError::TooManySectors);
    }
    Ok(sector_count as u32)
}

#[link_section = ".northstar.ata.pio.transfer"]
#[inline(never)]
fn encode_sector_count(sector_count: u32) -> Result<u8, AtaError> {
    if sector_count == 0 {
        return Err(AtaError::InvalidTransferLength);
    }
    if sector_count > MAX_SECTORS_PER_COMMAND {
        return Err(AtaError::TooManySectors);
    }
    Ok(sector_count as u8)
}

#[link_section = ".northstar.ata.pio.validate"]
#[inline(never)]
fn validate_lba_range(lba: u32, requested_sectors: u32, capacity: u32) -> Result<(), AtaError> {
    if requested_sectors == 0 {
        return Err(AtaError::InvalidTransferLength);
    }
    if requested_sectors > MAX_SECTORS_PER_COMMAND {
        return Err(AtaError::TooManySectors);
    }
    let end_exclusive = u64::from(lba) + u64::from(requested_sectors);
    if u64::from(lba) >= u64::from(LBA28_SECTOR_LIMIT)
        || end_exclusive > u64::from(LBA28_SECTOR_LIMIT)
    {
        return Err(AtaError::Lba28Range);
    }
    if end_exclusive > u64::from(capacity) {
        return Err(AtaError::OutOfRange {
            lba,
            sector_count: capacity,
        });
    }
    Ok(())
}

fn decode_identify(words: &[u16; 256]) -> Result<(u32, bool), AtaError> {
    if words[49] & (1 << 9) == 0 {
        return Err(AtaError::LbaNotSupported);
    }
    let sectors = u32::from(words[60]) | (u32::from(words[61]) << 16);
    if sectors == 0 {
        return Err(AtaError::InvalidCapacity);
    }
    let sector_count = sectors.min(LBA28_SECTOR_LIMIT);
    let command_set_valid = words[83] & 0xc000 == 0x4000;
    let flush_supported = command_set_valid && words[83] & (1 << 12) != 0;
    Ok((sector_count, flush_supported))
}

fn select_primary_master() -> Result<(), AtaError> {
    port_write_u8(DRIVE_HEAD_PORT, 0xa0);
    io_delay_400ns();
    wait_status(WaitPhase::IdentifyReady, StatusCondition::Ready)?;
    Ok(())
}

fn identify_locked() -> Result<(u32, bool), AtaError> {
    select_primary_master()?;
    let irq_sequence = ATA_IRQ_SEQUENCE.load(Ordering::Acquire);
    port_write_u8(STATUS_COMMAND_PORT, COMMAND_IDENTIFY);
    io_delay_400ns();
    wait_irq_after(
        irq_sequence,
        WaitPhase::IdentifyData,
        StatusCondition::DataRequest,
    )?;
    let mut words = [0u16; 256];
    for word in &mut words {
        *word = port_read_u16(DATA_PORT);
    }
    wait_status(
        WaitPhase::IdentifyComplete,
        StatusCondition::CommandComplete,
    )?;
    decode_identify(&words)
}

#[link_section = ".northstar.ata.pio.transfer"]
#[inline(never)]
fn prepare_lba28(lba: u32, sector_count: u32, phase: WaitPhase) -> Result<(), AtaError> {
    let encoded_sector_count = encode_sector_count(sector_count)?;
    port_write_u8(DRIVE_HEAD_PORT, 0xe0 | ((lba >> 24) as u8 & 0x0f));
    io_delay_400ns();
    wait_status(phase, StatusCondition::Ready)?;
    port_write_u8(SECTOR_COUNT_PORT, encoded_sector_count);
    port_write_u8(LBA_LOW_PORT, lba as u8);
    port_write_u8(LBA_MID_PORT, (lba >> 8) as u8);
    port_write_u8(LBA_HIGH_PORT, (lba >> 16) as u8);
    Ok(())
}

#[link_section = ".northstar.ata.pio.transfer"]
#[inline(never)]
fn read_sectors_locked(lba: u32, sector_count: u32, buffer: &mut [u8]) -> Result<(), AtaError> {
    prepare_lba28(lba, sector_count, WaitPhase::CommandReady)?;
    let mut irq_sequence = ATA_IRQ_SEQUENCE.load(Ordering::Acquire);
    port_write_u8(STATUS_COMMAND_PORT, COMMAND_READ_SECTORS);
    io_delay_400ns();
    for sector in buffer.chunks_exact_mut(SECTOR_SIZE) {
        wait_irq_after(
            irq_sequence,
            WaitPhase::ReadData,
            StatusCondition::DataRequest,
        )?;
        irq_sequence = ATA_IRQ_SEQUENCE.load(Ordering::Acquire);
        for index in 0..WORDS_PER_SECTOR {
            let bytes = port_read_u16(DATA_PORT).to_le_bytes();
            sector[index * 2] = bytes[0];
            sector[index * 2 + 1] = bytes[1];
        }
    }
    wait_status(WaitPhase::ReadComplete, StatusCondition::CommandComplete)?;
    Ok(())
}

#[link_section = ".northstar.ata.pio.transfer"]
#[inline(never)]
fn flush_cache_locked() -> Result<(), AtaError> {
    let irq_sequence = ATA_IRQ_SEQUENCE.load(Ordering::Acquire);
    port_write_u8(STATUS_COMMAND_PORT, COMMAND_FLUSH_CACHE);
    io_delay_400ns();
    wait_irq_after(
        irq_sequence,
        WaitPhase::FlushComplete,
        StatusCondition::CommandComplete,
    )?;
    Ok(())
}

#[link_section = ".northstar.ata.pio.transfer"]
#[inline(never)]
fn write_sectors_locked(lba: u32, sector_count: u32, buffer: &[u8]) -> Result<(), AtaError> {
    prepare_lba28(lba, sector_count, WaitPhase::CommandReady)?;
    port_write_u8(STATUS_COMMAND_PORT, COMMAND_WRITE_SECTORS);
    io_delay_400ns();
    wait_status(WaitPhase::WriteData, StatusCondition::DataRequest)?;
    let mut irq_sequence = ATA_IRQ_SEQUENCE.load(Ordering::Acquire);
    for (sector_index, sector) in buffer.chunks_exact(SECTOR_SIZE).enumerate() {
        for index in 0..WORDS_PER_SECTOR {
            let word = u16::from_le_bytes([sector[index * 2], sector[index * 2 + 1]]);
            port_write_u16(DATA_PORT, word);
        }
        let final_sector = sector_index + 1 == sector_count as usize;
        let (phase, condition) = if final_sector {
            (WaitPhase::WriteComplete, StatusCondition::CommandComplete)
        } else {
            (WaitPhase::WriteData, StatusCondition::DataRequest)
        };
        wait_irq_after(irq_sequence, phase, condition)?;
        irq_sequence = ATA_IRQ_SEQUENCE.load(Ordering::Acquire);
    }
    flush_cache_locked()
}

/// Probe the primary-master ATA device and initialize its bounded LBA28 range.
pub(crate) fn probe_primary_master() -> Result<DeviceInfo, AtaError> {
    if !ATA_INTERRUPTS_ENABLED.load(Ordering::Acquire) {
        return Err(AtaError::InterruptsNotEnabled);
    }
    let _guard = InterruptSpinGuard::acquire();
    unsafe {
        core::ptr::addr_of_mut!(PRIMARY_MASTER_SECTORS).write(0);
        core::ptr::addr_of_mut!(PRIMARY_MASTER_FLUSH_SUPPORTED).write(false);
    }
    let (sector_count, flush_supported) = identify_locked()?;
    unsafe {
        core::ptr::addr_of_mut!(PRIMARY_MASTER_SECTORS).write(sector_count);
        core::ptr::addr_of_mut!(PRIMARY_MASTER_FLUSH_SUPPORTED).write(flush_supported);
    }
    Ok(DeviceInfo { sector_count })
}

/// Read a nonempty whole-sector buffer (at most 256 sectors) from the primary-master disk.
/// If a device error occurs mid-command, already completed sectors remain in the buffer.
#[link_section = ".northstar.ata.pio.transfer"]
#[inline(never)]
pub(crate) fn read_sectors(lba: u32, buffer: &mut [u8]) -> Result<(), AtaError> {
    let requested_sectors = transfer_sector_count(buffer.len())?;
    if !ATA_INTERRUPTS_ENABLED.load(Ordering::Acquire) {
        return Err(AtaError::InterruptsNotEnabled);
    }
    let _guard = InterruptSpinGuard::acquire();
    let sector_count = unsafe { core::ptr::addr_of!(PRIMARY_MASTER_SECTORS).read() };
    if sector_count == 0 {
        return Err(AtaError::NotInitialized);
    }
    if requested_sectors == 1 {
        validate_lba(lba, sector_count)?;
    } else {
        validate_lba_range(lba, requested_sectors, sector_count)?;
    }
    read_sectors_locked(lba, requested_sectors, buffer)
}

/// Read exactly one 512-byte sector from the initialized primary-master disk.
#[link_section = ".northstar.ata.pio.transfer"]
#[inline(never)]
pub(crate) fn read_sector(lba: u32, buffer: &mut [u8; 512]) -> Result<(), AtaError> {
    read_sectors(lba, buffer)
}

/// Write a nonempty whole-sector buffer (at most 256 sectors), then flush once before success.
#[link_section = ".northstar.ata.pio.transfer"]
#[inline(never)]
pub(crate) fn write_sectors(lba: u32, buffer: &[u8]) -> Result<(), AtaError> {
    let requested_sectors = transfer_sector_count(buffer.len())?;
    if !ATA_INTERRUPTS_ENABLED.load(Ordering::Acquire) {
        return Err(AtaError::InterruptsNotEnabled);
    }
    let _guard = InterruptSpinGuard::acquire();
    let sector_count = unsafe { core::ptr::addr_of!(PRIMARY_MASTER_SECTORS).read() };
    if sector_count == 0 {
        return Err(AtaError::NotInitialized);
    }
    if requested_sectors == 1 {
        validate_lba(lba, sector_count)?;
    } else {
        validate_lba_range(lba, requested_sectors, sector_count)?;
    }
    let flush_supported = unsafe { core::ptr::addr_of!(PRIMARY_MASTER_FLUSH_SUPPORTED).read() };
    if !flush_supported {
        return Err(AtaError::FlushNotSupported);
    }
    write_sectors_locked(lba, requested_sectors, buffer)
}

/// Write one sector and issue ATA FLUSH CACHE before reporting durable success.
#[link_section = ".northstar.ata.pio.transfer"]
#[inline(never)]
pub(crate) fn write_sector(lba: u32, buffer: &[u8; 512]) -> Result<(), AtaError> {
    write_sectors(lba, buffer)
}

/// Flush every previously accepted write through ATA FLUSH CACHE.
#[link_section = ".northstar.ata.pio.transfer"]
#[inline(never)]
pub(crate) fn flush_cache() -> Result<(), AtaError> {
    if !ATA_INTERRUPTS_ENABLED.load(Ordering::Acquire) {
        return Err(AtaError::InterruptsNotEnabled);
    }
    let _guard = InterruptSpinGuard::acquire();
    if unsafe { core::ptr::addr_of!(PRIMARY_MASTER_SECTORS).read() } == 0 {
        return Err(AtaError::NotInitialized);
    }
    if !unsafe { core::ptr::addr_of!(PRIMARY_MASTER_FLUSH_SUPPORTED).read() } {
        return Err(AtaError::FlushNotSupported);
    }
    flush_cache_locked()
}

#[cfg(northstar_ata_pio_test)]
pub(crate) fn issue_invalid_command_for_test() -> Result<(), AtaError> {
    if !ATA_INTERRUPTS_ENABLED.load(Ordering::Acquire) {
        return Err(AtaError::InterruptsNotEnabled);
    }
    let _guard = InterruptSpinGuard::acquire();
    if unsafe { core::ptr::addr_of!(PRIMARY_MASTER_SECTORS).read() } == 0 {
        return Err(AtaError::NotInitialized);
    }
    port_write_u8(DRIVE_HEAD_PORT, 0xa0);
    io_delay_400ns();
    wait_status(WaitPhase::CommandReady, StatusCondition::Ready)?;
    let irq_sequence = ATA_IRQ_SEQUENCE.load(Ordering::Acquire);
    port_write_u8(STATUS_COMMAND_PORT, 0xff);
    io_delay_400ns();
    wait_irq_after(
        irq_sequence,
        WaitPhase::ReadComplete,
        StatusCondition::CommandComplete,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        decode_identify, encode_sector_count, transfer_sector_count, validate_lba,
        validate_lba_range, wait_irq_with, wait_status_with, AtaError, StatusCondition, WaitPhase,
        LBA28_MAX, LBA28_SECTOR_LIMIT, MAX_IRQ_POLLS, MAX_SECTORS_PER_COMMAND, MAX_STATUS_POLLS,
        SECTOR_SIZE,
    };

    #[test]
    fn lba28_capacity_and_end_boundaries_are_checked() {
        assert_eq!(validate_lba(0, 1), Ok(()));
        assert_eq!(validate_lba(LBA28_MAX, LBA28_SECTOR_LIMIT), Ok(()));
        assert_eq!(
            validate_lba(LBA28_SECTOR_LIMIT, LBA28_SECTOR_LIMIT),
            Err(AtaError::Lba28Range)
        );
        assert_eq!(
            validate_lba(7, 7),
            Err(AtaError::OutOfRange {
                lba: 7,
                sector_count: 7
            })
        );
    }

    #[test]
    fn multi_sector_lengths_and_count_register_are_bounded() {
        assert_eq!(
            transfer_sector_count(0),
            Err(AtaError::InvalidTransferLength)
        );
        assert_eq!(
            transfer_sector_count(SECTOR_SIZE - 1),
            Err(AtaError::InvalidTransferLength)
        );
        assert_eq!(transfer_sector_count(SECTOR_SIZE), Ok(1));
        assert_eq!(transfer_sector_count(SECTOR_SIZE * 2), Ok(2));
        assert_eq!(
            transfer_sector_count(SECTOR_SIZE * MAX_SECTORS_PER_COMMAND as usize),
            Ok(MAX_SECTORS_PER_COMMAND)
        );
        assert_eq!(
            transfer_sector_count(SECTOR_SIZE * (MAX_SECTORS_PER_COMMAND as usize + 1)),
            Err(AtaError::TooManySectors)
        );
        assert_eq!(encode_sector_count(1), Ok(1));
        assert_eq!(encode_sector_count(255), Ok(255));
        assert_eq!(encode_sector_count(256), Ok(0));
        assert_eq!(encode_sector_count(0), Err(AtaError::InvalidTransferLength));
        assert_eq!(encode_sector_count(257), Err(AtaError::TooManySectors));
    }

    #[test]
    fn multi_sector_ranges_reject_capacity_and_lba28_crossings() {
        assert_eq!(validate_lba_range(0, 2, 2), Ok(()));
        assert_eq!(
            validate_lba_range(LBA28_MAX - 1, 2, LBA28_SECTOR_LIMIT),
            Ok(())
        );
        assert_eq!(
            validate_lba_range(LBA28_SECTOR_LIMIT - 256, 256, LBA28_SECTOR_LIMIT),
            Ok(())
        );
        assert_eq!(
            validate_lba_range(1, 2, 2),
            Err(AtaError::OutOfRange {
                lba: 1,
                sector_count: 2
            })
        );
        assert_eq!(
            validate_lba_range(LBA28_MAX, 2, LBA28_SECTOR_LIMIT),
            Err(AtaError::Lba28Range)
        );
        assert_eq!(
            validate_lba_range(LBA28_SECTOR_LIMIT, 1, LBA28_SECTOR_LIMIT),
            Err(AtaError::Lba28Range)
        );
        assert_eq!(
            validate_lba_range(0, 0, LBA28_SECTOR_LIMIT),
            Err(AtaError::InvalidTransferLength)
        );
        assert_eq!(
            validate_lba_range(0, 257, LBA28_SECTOR_LIMIT),
            Err(AtaError::TooManySectors)
        );
    }

    #[test]
    fn identify_capacity_is_clamped_to_lba28_and_checks_capabilities() {
        let mut words = [0u16; 256];
        words[49] = 1 << 9;
        words[60] = 0xffff;
        words[61] = 0xffff;
        words[83] = (1 << 14) | (1 << 12);
        assert_eq!(decode_identify(&words), Ok((LBA28_SECTOR_LIMIT, true)));

        words[83] = 1 << 12;
        assert_eq!(decode_identify(&words), Ok((LBA28_SECTOR_LIMIT, false)));

        words[49] = 0;
        assert_eq!(decode_identify(&words), Err(AtaError::LbaNotSupported));
        words[49] = 1 << 9;
        words[60] = 0;
        words[61] = 0;
        assert_eq!(decode_identify(&words), Err(AtaError::InvalidCapacity));
    }

    #[test]
    fn status_wait_handles_busy_then_data_and_device_errors() {
        let mut statuses = [0x80, 0x40, 0x48].into_iter();
        assert_eq!(
            wait_status_with(
                || statuses.next().unwrap(),
                || 0,
                WaitPhase::ReadData,
                StatusCondition::DataRequest,
            ),
            Ok(0x48)
        );
        assert_eq!(
            wait_status_with(
                || 0x41,
                || 0x04,
                WaitPhase::ReadData,
                StatusCondition::DataRequest,
            ),
            Err(AtaError::DeviceError {
                status: 0x41,
                error: 0x04
            })
        );
        assert_eq!(
            wait_status_with(
                || 0x60,
                || 0,
                WaitPhase::ReadData,
                StatusCondition::DataRequest,
            ),
            Err(AtaError::DeviceFault { status: 0x60 })
        );
    }

    #[test]
    fn absent_device_and_bounded_busy_timeout_are_reported() {
        assert_eq!(
            wait_status_with(
                || 0xff,
                || 0,
                WaitPhase::IdentifyReady,
                StatusCondition::Ready,
            ),
            Err(AtaError::NoDevice)
        );
        let mut polls = 0usize;
        assert_eq!(
            wait_status_with(
                || {
                    polls += 1;
                    0x80
                },
                || 0,
                WaitPhase::FlushComplete,
                StatusCondition::CommandComplete,
            ),
            Err(AtaError::Timeout(WaitPhase::FlushComplete))
        );
        assert_eq!(polls, MAX_STATUS_POLLS);
    }

    #[test]
    fn irq_wait_handles_busy_data_and_device_errors() {
        let mut events = [Some((0x80, 0)), Some((0x40, 0)), Some((0x48, 0))].into_iter();
        assert_eq!(
            wait_irq_with(
                || events.next().unwrap(),
                WaitPhase::ReadData,
                StatusCondition::DataRequest,
            ),
            Ok(0x48)
        );
        assert_eq!(
            wait_irq_with(
                || Some((0x41, 0x04)),
                WaitPhase::WriteComplete,
                StatusCondition::CommandComplete,
            ),
            Err(AtaError::DeviceError {
                status: 0x41,
                error: 0x04
            })
        );
        assert_eq!(
            wait_irq_with(
                || Some((0x60, 0)),
                WaitPhase::FlushComplete,
                StatusCondition::CommandComplete,
            ),
            Err(AtaError::DeviceFault { status: 0x60 })
        );
        assert_eq!(
            wait_irq_with(
                || Some((0xff, 0)),
                WaitPhase::IdentifyData,
                StatusCondition::DataRequest,
            ),
            Err(AtaError::NoDevice)
        );
    }

    #[test]
    fn irq_wait_timeout_is_bounded_without_an_event() {
        let mut polls = 0usize;
        assert_eq!(
            wait_irq_with(
                || {
                    polls += 1;
                    None
                },
                WaitPhase::ReadComplete,
                StatusCondition::CommandComplete,
            ),
            Err(AtaError::Timeout(WaitPhase::ReadComplete))
        );
        assert_eq!(polls, MAX_IRQ_POLLS);
    }
}
