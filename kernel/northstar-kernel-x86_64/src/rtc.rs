//! CMOS RTC wall-clock access and Gregorian UTC conversion.
//!
//! The CMOS index/data pair (ports 0x70/0x71) is shared hardware state. This
//! module preserves the caller's maskable-interrupt state and disables
//! maskable interrupts for the complete sample. It deliberately leaves NMI
//! enabled: the kernel policy must keep NMI enabled, and NMI handlers must not
//! access CMOS. With no AP startup or other CMOS client in the current kernel,
//! this serializes the present single-CPU callers. External serialization is
//! required before using the module with multiple CPUs or another CMOS client.
//!
//! The RTC is interpreted as UTC; firmware/platform configuration must store
//! UTC in the hardware clock for that interpretation to be correct.

use core::arch::asm;
use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, Ordering};

const CMOS_INDEX_PORT: u16 = 0x70;
const CMOS_DATA_PORT: u16 = 0x71;
const CMOS_IO_DELAY_PORT: u16 = 0x80;
const CMOS_SECONDS: u8 = 0x00;
const CMOS_MINUTES: u8 = 0x02;
const CMOS_HOURS: u8 = 0x04;
const CMOS_DAY: u8 = 0x07;
const CMOS_MONTH: u8 = 0x08;
const CMOS_YEAR: u8 = 0x09;
const CMOS_STATUS_A: u8 = 0x0a;
const CMOS_STATUS_B: u8 = 0x0b;
const CMOS_STATUS_D: u8 = 0x0d;
const CMOS_UIP: u8 = 0x80;
const CMOS_B_SET: u8 = 0x80;
const CMOS_D_VRT: u8 = 0x80;
const RFLAGS_IF: usize = 1 << 9;
const MAX_UIP_POLLS: usize = 4096;
const MAX_STABLE_ATTEMPTS: usize = 8;
static CMOS_ACCESS_LOCK: AtomicBool = AtomicBool::new(false);

/// A validated Gregorian UTC wall-clock value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl DateTime {
    /// Return nonnegative seconds from 1970-01-01T00:00:00Z.
    ///
    /// Values before the Unix epoch are rejected rather than wrapped.
    pub fn seconds_since_1970(self) -> Result<u64, RtcError> {
        validate_datetime(self)?;
        if self.year < 1970 {
            return Err(RtcError::BeforeUnixEpoch);
        }

        let days = days_before_year(self.year) - days_before_year(1970)
            + days_before_month(self.year, self.month) as u64
            + u64::from(self.day - 1);
        Ok(days * 86_400
            + u64::from(self.hour) * 3_600
            + u64::from(self.minute) * 60
            + u64::from(self.second))
    }
}

/// Failure while sampling or validating the CMOS RTC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RtcError {
    /// CMOS UIP remained set for the full bounded polling interval.
    UpdateTimeout,
    /// The clock changed during every bounded snapshot attempt.
    Unstable,
    /// Status D says RTC time/battery validity is not guaranteed (VRT = 0).
    InvalidRtcState,
    /// Status B SET indicates that RTC updates are inhibited/frozen.
    UpdatesDisabled,
    /// A packed-BCD digit or a field's encoded range was invalid.
    InvalidEncoding,
    /// The decoded calendar date or time is not Gregorian-valid.
    InvalidDateTime,
    /// The requested century CMOS index is unsupported or unsafe to read.
    InvalidCenturyRegister,
    /// A valid Gregorian date precedes 1970 and has no nonnegative epoch value.
    BeforeUnixEpoch,
}

/// Sample current UTC from MC146818-compatible CMOS RTC registers.
///
/// Pass the century CMOS register only when it has been obtained from a
/// validated firmware table; index zero means unsupported, and indices at or
/// above 0x80 cannot be encoded on port 0x70. `None` uses the fixed 1970--2069
/// pivot (`00..=69` maps to 2000..=2069, `70..=99` to 1970..=1999).
/// The implementation does not read CMOS register C (0x0c), which is
/// read-to-clear for RTC interrupt flags. Status D's VRT bit must be set, and
/// status B's SET bit must be clear.
///
/// # Concurrency and NMI policy
/// This operation saves/disables/restores local maskable interrupts and takes
/// this module's atomic CMOS lock. NMI stays enabled and the kernel's NMI
/// handler must not access CMOS; port 0x70 cannot be used to portably
/// save/restore a prior NMI-mask state (some emulators read it as 0xff). The
/// current kernel starts only the bootstrap CPU and has no other CMOS client.
/// Any unrelated CMOS user must share this lock/protocol; calling it where NMI
/// is disabled is outside this API's contract.
pub fn read_utc(century_register: Option<u8>) -> Result<DateTime, RtcError> {
    validate_century_register(century_register)?;
    let _guard = InterruptGuard::acquire();
    let mut cmos = HardwareCmos;
    read_with(&mut cmos, century_register)
}

/// Narrow hardware seam kept crate-visible for deterministic host tests.
pub(crate) trait CmosIo {
    fn read_register(&mut self, register: u8) -> u8;

    /// Wait between UIP polls. Hardware uses the legacy x86 I/O delay port;
    /// host fakes may leave this as a no-op to keep tests deterministic.
    fn wait_for_update(&mut self) {}
}

/// Read and decode through an injected CMOS interface; it performs no port I/O.
pub(crate) fn read_with(
    io: &mut impl CmosIo,
    century_register: Option<u8>,
) -> Result<DateTime, RtcError> {
    validate_century_register(century_register)?;
    let raw = stable_snapshot(io, century_register)?;
    decode_snapshot(raw, century_register)
}

struct HardwareCmos;

impl CmosIo for HardwareCmos {
    #[inline]
    fn read_register(&mut self, register: u8) -> u8 {
        // Every selector validated by read_with is representable and has bit 7
        // clear, so this keeps NMI enabled. The NMI handler is required not to
        // access CMOS; IF is disabled by InterruptGuard for maskable handlers.
        unsafe {
            asm!(
                "out dx, al",
                in("dx") CMOS_INDEX_PORT,
                in("al") register,
                options(nostack, preserves_flags)
            );
        }
        let value: u8;
        unsafe {
            asm!(
                "in al, dx",
                in("dx") CMOS_DATA_PORT,
                out("al") value,
                options(nostack, preserves_flags)
            );
        }
        value
    }

    #[inline]
    fn wait_for_update(&mut self) {
        // A bounded series of legacy I/O delays gives each UIP poll a
        // hardware-scale interval, unlike a CPU spin or a disabled-IRQ tick.
        // The exact delay is platform-dependent; MAX_UIP_POLLS is the hard cap.
        unsafe {
            asm!(
                "out dx, al",
                in("dx") CMOS_IO_DELAY_PORT,
                in("al") 0u8,
                options(nostack, preserves_flags)
            );
        }
    }
}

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
        while CMOS_ACCESS_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spin_loop();
        }
        Self {
            restore_interrupts: flags & RFLAGS_IF != 0,
        }
    }
}

impl Drop for InterruptGuard {
    fn drop(&mut self) {
        CMOS_ACCESS_LOCK.store(false, Ordering::Release);
        if self.restore_interrupts {
            unsafe { asm!("sti", options(nomem, nostack)) };
        }
    }
}

#[derive(Clone, Copy)]
struct RawSnapshot {
    second: u8,
    minute: u8,
    hour: u8,
    day: u8,
    month: u8,
    year: u8,
    century: Option<u8>,
    status_b: u8,
    status_d: u8,
}

fn stable_snapshot(
    io: &mut impl CmosIo,
    century_register: Option<u8>,
) -> Result<RawSnapshot, RtcError> {
    for _ in 0..MAX_STABLE_ATTEMPTS {
        let second_before = io.read_register(CMOS_SECONDS);
        let mut ready = false;
        for _ in 0..MAX_UIP_POLLS {
            io.wait_for_update();
            if io.read_register(CMOS_STATUS_A) & CMOS_UIP == 0 {
                ready = true;
                break;
            }
        }
        if !ready {
            return Err(RtcError::UpdateTimeout);
        }

        let second_after_wait = io.read_register(CMOS_SECONDS);
        if second_before != second_after_wait {
            continue;
        }

        let minute = io.read_register(CMOS_MINUTES);
        let hour = io.read_register(CMOS_HOURS);
        let day = io.read_register(CMOS_DAY);
        let month = io.read_register(CMOS_MONTH);
        let year = io.read_register(CMOS_YEAR);
        let century = century_register.map(|register| io.read_register(register));
        let status_b = io.read_register(CMOS_STATUS_B);
        let status_d = io.read_register(CMOS_STATUS_D);
        let update_in_progress = io.read_register(CMOS_STATUS_A) & CMOS_UIP != 0;
        let second_after_fields = io.read_register(CMOS_SECONDS);

        if !update_in_progress && second_after_wait == second_after_fields {
            return Ok(RawSnapshot {
                second: second_after_fields,
                minute,
                hour,
                day,
                month,
                year,
                century,
                status_b,
                status_d,
            });
        }
    }
    Err(RtcError::Unstable)
}

fn decode_snapshot(raw: RawSnapshot, century_register: Option<u8>) -> Result<DateTime, RtcError> {
    if raw.status_d & CMOS_D_VRT == 0 {
        return Err(RtcError::InvalidRtcState);
    }
    if raw.status_b & CMOS_B_SET != 0 {
        return Err(RtcError::UpdatesDisabled);
    }

    let binary = raw.status_b & 0x04 != 0;
    let hour_24 = raw.status_b & 0x02 != 0;

    let second = decode_number(raw.second, binary)?;
    let minute = decode_number(raw.minute, binary)?;
    let hour = if hour_24 {
        // Bit 7 is only PM in 12-hour mode; it is never valid in 24-hour mode.
        if raw.hour & 0x80 != 0 {
            return Err(RtcError::InvalidEncoding);
        }
        decode_number(raw.hour, binary)?
    } else {
        let pm = raw.hour & 0x80 != 0;
        let twelve_hour = decode_number(raw.hour & 0x7f, binary)?;
        if !(1..=12).contains(&twelve_hour) {
            return Err(RtcError::InvalidEncoding);
        }
        match (twelve_hour, pm) {
            (12, false) => 0,
            (12, true) => 12,
            (hour, true) => hour + 12,
            (hour, false) => hour,
        }
    };
    let day = decode_number(raw.day, binary)?;
    let month = decode_number(raw.month, binary)?;
    let year_field = decode_number(raw.year, binary)?;
    if year_field > 99 {
        return Err(RtcError::InvalidEncoding);
    }

    let year = match (century_register, raw.century) {
        (Some(_), Some(encoded_century)) => {
            let century = decode_number(encoded_century, binary)?;
            if century == 0 || century > 99 || encoded_century == 0xff {
                return Err(RtcError::InvalidEncoding);
            }
            u16::from(century) * 100 + u16::from(year_field)
        }
        (None, None) if year_field <= 69 => 2000 + u16::from(year_field),
        (None, None) => 1900 + u16::from(year_field),
        _ => return Err(RtcError::InvalidEncoding),
    };

    let datetime = DateTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
    };
    validate_datetime(datetime)?;
    Ok(datetime)
}

fn validate_century_register(register: Option<u8>) -> Result<(), RtcError> {
    if let Some(register) = register {
        // ACPI/FADT index 0 means no century register. Reject the entire
        // standard RTC register range: time/status registers are not century
        // storage, and status C (0x0c) is read-to-clear. Port 0x70's bit 7
        // controls NMI masking, so indices >= 0x80 are not representable here.
        if register <= CMOS_STATUS_D || register >= 0x80 {
            return Err(RtcError::InvalidCenturyRegister);
        }
    }
    Ok(())
}

fn decode_number(value: u8, binary: bool) -> Result<u8, RtcError> {
    if binary {
        return Ok(value);
    }
    let low = value & 0x0f;
    let high = value >> 4;
    if low > 9 || high > 9 {
        return Err(RtcError::InvalidEncoding);
    }
    Ok(high * 10 + low)
}

fn validate_datetime(value: DateTime) -> Result<(), RtcError> {
    if value.year == 0
        || !(1..=12).contains(&value.month)
        || value.hour > 23
        || value.minute > 59
        || value.second > 59
    {
        return Err(RtcError::InvalidDateTime);
    }
    let maximum_day = days_in_month(value.year, value.month);
    if value.day == 0 || value.day > maximum_day {
        return Err(RtcError::InvalidDateTime);
    }
    Ok(())
}

fn is_leap_year(year: u16) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn days_before_month(year: u16, month: u8) -> u16 {
    let mut days = 0u16;
    let mut current = 1u8;
    while current < month {
        days += u16::from(days_in_month(year, current));
        current += 1;
    }
    days
}

fn days_before_year(year: u16) -> u64 {
    let prior = u64::from(year - 1);
    365 * prior + prior / 4 - prior / 100 + prior / 400
}
