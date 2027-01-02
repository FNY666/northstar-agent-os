#[cfg(target_arch = "x86_64")]
use core::arch::asm;
use core::hint::spin_loop;
#[cfg(target_arch = "x86_64")]
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_arch = "x86_64")]
use northstar_arch::AtaRegister;
#[cfg(target_arch = "x86_64")]
use northstar_arch::x86_64::{
    ata_read_data_u16, ata_read_u8, ata_write_data_u16, ata_write_u8,
};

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
const LBA28_SECTOR_LIMIT: u32 = 1 << 28;
const LBA28_MAX: u32 = LBA28_SECTOR_LIMIT - 1;
pub(crate) const MAX_STATUS_POLLS: usize = 1_000_000;
const ATA_TIMEOUT_TICKS: u32 = 3_000;
#[cfg(target_arch = "x86_64")]
const INTERRUPT_FLAG: usize = 1 << 9;

#[cfg(target_arch = "x86_64")]
static ATA_COMMAND_LOCK: AtomicBool = AtomicBool::new(false);
#[cfg(target_arch = "x86_64")]
static mut PRIMARY_MASTER_SECTORS: u32 = 0;
#[cfg(target_arch = "x86_64")]
static mut PRIMARY_MASTER_FLUSH_SUPPORTED: bool = false;
#[cfg(northstar_ata_pio_test)]
static ATA_PERMANENT_BUSY_INJECTION: AtomicBool = AtomicBool::new(false);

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
pub(crate) enum StatusCondition {
    Ready,
    DataRequest,
    CommandComplete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AtaError {
    NotInitialized,
    NoDevice,
    Timeout {
        phase: WaitPhase,
        last_status: u8,
        last_error: u8,
        polls: u32,
    },
    DeviceError { status: u8, error: u8 },
    DeviceFault { status: u8 },
    Lba28Range,
    OutOfRange { lba: u32, sector_count: u32 },
    InvalidTransfer,
    LbaNotSupported,
    InvalidCapacity,
    FlushNotSupported,
}

impl AtaError {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NotInitialized => "not_initialized",
            Self::NoDevice => "no_device",
            Self::Timeout { .. } => "timeout",
            Self::DeviceError { .. } => "device_error",
            Self::DeviceFault { .. } => "device_fault",
            Self::Lba28Range => "lba28_range",
            Self::OutOfRange { .. } => "out_of_range",
            Self::InvalidTransfer => "invalid_transfer",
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

#[cfg(target_arch = "x86_64")]
struct InterruptSpinGuard {
    restore_interrupts: bool,
}

#[cfg(target_arch = "x86_64")]
impl InterruptSpinGuard {
    fn acquire() -> Self {
        let flags: usize;
        // SAFETY: This guard owns the CPU interrupt mask while the ATA lock
        // is acquired, so the saved flags and CLI/restore sequence are paired.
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
        Self {
            restore_interrupts: flags & INTERRUPT_FLAG != 0,
        }
    }
}

#[cfg(target_arch = "x86_64")]
impl Drop for InterruptSpinGuard {
    fn drop(&mut self) {
        ATA_COMMAND_LOCK.store(false, Ordering::Release);
        if self.restore_interrupts {
            // SAFETY: restore_interrupts is derived from the paired pushfq;
            // only the guard that disabled interrupts can restore them.
            unsafe { asm!("sti", options(nomem, nostack)) };
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn io_delay_400ns() {
    for _ in 0..4 {
        let _ = ata_read_u8(AtaRegister::AltStatusControl);
    }
}

pub(crate) fn wait_status_with(
    mut read_status: impl FnMut() -> u8,
    mut read_error: impl FnMut() -> u8,
    phase: WaitPhase,
    condition: StatusCondition,
) -> Result<u8, AtaError> {
    let mut last_status = 0;
    #[cfg(all(target_arch = "x86_64", not(test)))]
    let start_tick = crate::monotonic_timer_ticks();
    for iteration in 0..MAX_STATUS_POLLS {
        #[cfg(test)]
        let _ = iteration;
        // The existing poll budget remains the timeout. A host yield does not
        // reset it, and cannot introduce an earlier timeout or a retry loop.
        #[cfg(all(target_arch = "x86_64", not(test)))]
        if iteration != 0 && iteration % 1024 == 0 {
            crate::host_wait::yield_to_host_masked();
        }
        let status = read_status();
        last_status = status;
        if status == 0 || status == u8::MAX {
            return Err(AtaError::NoDevice);
        }
        if status & STATUS_BSY != 0 {
            // A controller that remains busy must still be bounded by the
            // monotonic deadline. Checking only after this branch would make
            // the PIT deadline unreachable for a permanently-BSY device.
            #[cfg(all(target_arch = "x86_64", not(test)))]
            if crate::monotonic_timer_ticks().wrapping_sub(start_tick) >= ATA_TIMEOUT_TICKS {
                return Err(AtaError::Timeout {
                    phase,
                    last_status,
                    last_error: read_error(),
                    polls: iteration.saturating_add(1) as u32,
                });
            }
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
        #[cfg(all(target_arch = "x86_64", not(test)))]
        if crate::monotonic_timer_ticks().wrapping_sub(start_tick) >= ATA_TIMEOUT_TICKS {
            return Err(AtaError::Timeout {
                phase,
                last_status,
                last_error: read_error(),
                polls: iteration.saturating_add(1) as u32,
            });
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
    Err(AtaError::Timeout {
        phase,
        last_status,
        last_error: read_error(),
        polls: MAX_STATUS_POLLS as u32,
    })
}

#[cfg(target_arch = "x86_64")]
fn wait_status(phase: WaitPhase, condition: StatusCondition) -> Result<u8, AtaError> {
    wait_status_with(
        || {
            #[cfg(northstar_ata_pio_test)]
            if ATA_PERMANENT_BUSY_INJECTION.load(Ordering::Relaxed) {
                return STATUS_BSY;
            }
            ata_read_u8(AtaRegister::AltStatusControl)
        },
        || ata_read_u8(AtaRegister::Error),
        phase,
        condition,
    )
}

/// Enable a permanent controller-busy response for the dedicated QEMU fault
/// injection boot. This exists only in `northstar_ata_pio_test` builds.
#[cfg(all(northstar_ata_pio_test, target_arch = "x86_64"))]
pub(crate) fn enable_permanent_busy_injection_for_test() {
    ATA_PERMANENT_BUSY_INJECTION.store(true, Ordering::Relaxed);
}

fn validate_lba(lba: u32, sector_count: u32) -> Result<(), AtaError> {
    validate_lba_range(lba, 1, sector_count)
}

fn validate_lba_range(lba: u32, count: usize, sector_count: u32) -> Result<(), AtaError> {
    if lba > LBA28_MAX {
        return Err(AtaError::Lba28Range);
    }
    if lba >= sector_count {
        return Err(AtaError::OutOfRange { lba, sector_count });
    }
    if !(1..=8).contains(&count)
        || lba
            .checked_add(count as u32)
            .is_none_or(|end| end > sector_count || end > LBA28_SECTOR_LIMIT)
    {
        return Err(AtaError::InvalidTransfer);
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

#[cfg(target_arch = "x86_64")]
fn select_primary_master() -> Result<(), AtaError> {
    ata_write_u8(AtaRegister::DriveHead, 0xa0);
    io_delay_400ns();
    wait_status(WaitPhase::IdentifyReady, StatusCondition::Ready)?;
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn identify_locked() -> Result<(u32, bool), AtaError> {
    select_primary_master()?;
    ata_write_u8(AtaRegister::StatusCommand, COMMAND_IDENTIFY);
    io_delay_400ns();
    wait_status(WaitPhase::IdentifyData, StatusCondition::DataRequest)?;
    let mut words = [0u16; 256];
    for word in &mut words {
        *word = ata_read_data_u16();
    }
    wait_status(
        WaitPhase::IdentifyComplete,
        StatusCondition::CommandComplete,
    )?;
    decode_identify(&words)
}

#[cfg(target_arch = "x86_64")]
fn prepare_lba28(lba: u32, count: usize, phase: WaitPhase) -> Result<(), AtaError> {
    ata_write_u8(AtaRegister::DriveHead, 0xe0 | ((lba >> 24) as u8 & 0x0f));
    io_delay_400ns();
    wait_status(phase, StatusCondition::Ready)?;
    ata_write_u8(AtaRegister::SectorCount, count as u8);
    ata_write_u8(AtaRegister::LbaLow, lba as u8);
    ata_write_u8(AtaRegister::LbaMid, (lba >> 8) as u8);
    ata_write_u8(AtaRegister::LbaHigh, (lba >> 16) as u8);
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn read_sectors_locked(lba: u32, buffer: &mut [u8], count: usize) -> Result<(), AtaError> {
    prepare_lba28(lba, count, WaitPhase::CommandReady)?;
    ata_write_u8(AtaRegister::StatusCommand, COMMAND_READ_SECTORS);
    io_delay_400ns();
    for sector_index in 0..count {
        wait_status(WaitPhase::ReadData, StatusCondition::DataRequest)?;
        let offset = sector_index * 512;
        for index in 0..WORDS_PER_SECTOR {
            let bytes = ata_read_data_u16().to_le_bytes();
            buffer[offset + index * 2] = bytes[0];
            buffer[offset + index * 2 + 1] = bytes[1];
        }
        io_delay_400ns();
    }
    wait_status(WaitPhase::ReadComplete, StatusCondition::CommandComplete)?;
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn flush_cache_locked() -> Result<(), AtaError> {
    ata_write_u8(AtaRegister::StatusCommand, COMMAND_FLUSH_CACHE);
    io_delay_400ns();
    wait_status(WaitPhase::FlushComplete, StatusCondition::CommandComplete)?;
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn write_sectors_locked(lba: u32, buffer: &[u8], count: usize) -> Result<(), AtaError> {
    prepare_lba28(lba, count, WaitPhase::CommandReady)?;
    ata_write_u8(AtaRegister::StatusCommand, COMMAND_WRITE_SECTORS);
    io_delay_400ns();
    for sector_index in 0..count {
        wait_status(WaitPhase::WriteData, StatusCondition::DataRequest)?;
        let offset = sector_index * 512;
        for index in 0..WORDS_PER_SECTOR {
            let word =
                u16::from_le_bytes([buffer[offset + index * 2], buffer[offset + index * 2 + 1]]);
            ata_write_data_u16(word);
        }
        io_delay_400ns();
    }
    wait_status(WaitPhase::WriteComplete, StatusCondition::CommandComplete)?;
    Ok(())
}

/// Probe the primary-master ATA device and initialize its bounded LBA28 range.
#[cfg(target_arch = "x86_64")]
pub(crate) fn probe_primary_master() -> Result<DeviceInfo, AtaError> {
    let _guard = InterruptSpinGuard::acquire();
    // SAFETY: InterruptSpinGuard serializes all access to these kernel-owned
    // device state cells; the raw cells are never exposed to callers.
    unsafe {
        core::ptr::addr_of_mut!(PRIMARY_MASTER_SECTORS).write(0);
        core::ptr::addr_of_mut!(PRIMARY_MASTER_FLUSH_SUPPORTED).write(false);
    }
    let (sector_count, flush_supported) = identify_locked()?;
    // SAFETY: The same guard remains held, so these writes cannot race ATA
    // readers or another command path.
    unsafe {
        core::ptr::addr_of_mut!(PRIMARY_MASTER_SECTORS).write(sector_count);
        core::ptr::addr_of_mut!(PRIMARY_MASTER_FLUSH_SUPPORTED).write(flush_supported);
    }
    Ok(DeviceInfo { sector_count })
}

/// Read exactly one 512-byte sector from the initialized primary-master disk.
#[cfg(target_arch = "x86_64")]
pub(crate) fn read_sector(lba: u32, buffer: &mut [u8; 512]) -> Result<(), AtaError> {
    read_sectors(lba, buffer)
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn read_sectors(lba: u32, buffer: &mut [u8]) -> Result<(), AtaError> {
    let _guard = InterruptSpinGuard::acquire();
    // SAFETY: The guard serializes access to the kernel-owned initialization
    // cell and no reference to the mutable static escapes this read.
    let sector_count = unsafe { core::ptr::addr_of!(PRIMARY_MASTER_SECTORS).read() };
    if sector_count == 0 {
        return Err(AtaError::NotInitialized);
    }
    validate_lba_range(lba, buffer.len() / 512, sector_count)?;
    if !buffer.len().is_multiple_of(512) {
        return Err(AtaError::InvalidTransfer);
    }
    read_sectors_locked(lba, buffer, buffer.len() / 512)
}

/// Write one sector and issue ATA FLUSH CACHE before reporting durable success.
#[cfg(target_arch = "x86_64")]
pub(crate) fn write_sector(lba: u32, buffer: &[u8; 512]) -> Result<(), AtaError> {
    write_sectors(lba, buffer)
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn write_sectors(lba: u32, buffer: &[u8]) -> Result<(), AtaError> {
    write_sectors_deferred(lba, buffer)?;
    flush_cache()
}

/// Write without its own barrier. The caller must flush before durable success.
#[cfg(target_arch = "x86_64")]
pub(crate) fn write_sector_deferred(lba: u32, buffer: &[u8; 512]) -> Result<(), AtaError> {
    write_sectors_deferred(lba, buffer)
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn write_sectors_deferred(lba: u32, buffer: &[u8]) -> Result<(), AtaError> {
    let _guard = InterruptSpinGuard::acquire();
    // SAFETY: The guard serializes access to the kernel-owned initialization
    // cell and no reference to the mutable static escapes this read.
    let sector_count = unsafe { core::ptr::addr_of!(PRIMARY_MASTER_SECTORS).read() };
    if sector_count == 0 {
        return Err(AtaError::NotInitialized);
    }
    validate_lba_range(lba, buffer.len() / 512, sector_count)?;
    if !buffer.len().is_multiple_of(512) {
        return Err(AtaError::InvalidTransfer);
    }
    // SAFETY: The same guard protects the flush capability cell for the full
    // command sequence.
    let flush_supported = unsafe { core::ptr::addr_of!(PRIMARY_MASTER_FLUSH_SUPPORTED).read() };
    if !flush_supported {
        return Err(AtaError::FlushNotSupported);
    }
    write_sectors_locked(lba, buffer, buffer.len() / 512)
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn flush_cache() -> Result<(), AtaError> {
    let _guard = InterruptSpinGuard::acquire();
    // SAFETY: The guard serializes the kernel-owned initialization cell read.
    if unsafe { core::ptr::addr_of!(PRIMARY_MASTER_SECTORS).read() } == 0 {
        return Err(AtaError::NotInitialized);
    }
    // SAFETY: The guard remains held while reading the kernel-owned flush
    // capability cell.
    if !unsafe { core::ptr::addr_of!(PRIMARY_MASTER_FLUSH_SUPPORTED).read() } {
        return Err(AtaError::FlushNotSupported);
    }
    flush_cache_locked()
}

#[cfg(northstar_ata_pio_test)]
#[cfg(target_arch = "x86_64")]
pub(crate) fn issue_invalid_command_for_test() -> Result<(), AtaError> {
    let _guard = InterruptSpinGuard::acquire();
    // SAFETY: The guard serializes this test-only read of kernel-owned state.
    if unsafe { core::ptr::addr_of!(PRIMARY_MASTER_SECTORS).read() } == 0 {
        return Err(AtaError::NotInitialized);
    }
    ata_write_u8(AtaRegister::DriveHead, 0xa0);
    io_delay_400ns();
    wait_status(WaitPhase::CommandReady, StatusCondition::Ready)?;
    ata_write_u8(AtaRegister::StatusCommand, 0xff);
    io_delay_400ns();
    wait_status(WaitPhase::ReadComplete, StatusCondition::CommandComplete)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        decode_identify, validate_lba, validate_lba_range, wait_status_with, AtaError,
        StatusCondition, WaitPhase, LBA28_MAX, LBA28_SECTOR_LIMIT, MAX_STATUS_POLLS,
    };

    #[test]
    fn multi_sector_lba28_bounds_and_overflow_are_rejected_before_io() {
        assert_eq!(validate_lba_range(0, 8, 8), Ok(()));
        assert_eq!(
            validate_lba_range(LBA28_SECTOR_LIMIT - 8, 8, LBA28_SECTOR_LIMIT),
            Ok(())
        );
        assert_eq!(validate_lba_range(0, 0, 8), Err(AtaError::InvalidTransfer));
        assert_eq!(validate_lba_range(0, 9, 8), Err(AtaError::InvalidTransfer));
        assert_eq!(validate_lba_range(1, 8, 8), Err(AtaError::InvalidTransfer));
        assert_eq!(
            validate_lba_range(LBA28_SECTOR_LIMIT - 7, 8, u32::MAX),
            Err(AtaError::InvalidTransfer)
        );
        assert_eq!(
            validate_lba_range(u32::MAX, 8, u32::MAX),
            Err(AtaError::Lba28Range)
        );
    }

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
            Err(AtaError::Timeout {
                phase: WaitPhase::FlushComplete,
                last_status: 0x80,
                last_error: 0,
                polls: MAX_STATUS_POLLS as u32,
            })
        );
        assert_eq!(polls, MAX_STATUS_POLLS);
    }
}
