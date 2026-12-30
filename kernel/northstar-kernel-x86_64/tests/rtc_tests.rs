#[path = "../src/rtc.rs"]
mod rtc;

use rtc::{read_with, CmosIo, DateTime, RtcError};
use std::collections::VecDeque;

const STATUS_A: u8 = 0x0a;
const STATUS_B: u8 = 0x0b;
const STATUS_D: u8 = 0x0d;
const SECONDS: u8 = 0x00;

struct FakeCmos {
    registers: [u8; 128],
    status_a_reads: VecDeque<u8>,
    seconds_reads: VecDeque<u8>,
    read_log: Vec<u8>,
    update_waits: usize,
}

impl FakeCmos {
    fn new() -> Self {
        let mut registers = [0; 128];
        registers[SECONDS as usize] = 0x56;
        registers[0x02] = 0x34;
        registers[0x04] = 0x23;
        registers[0x07] = 0x29;
        registers[0x08] = 0x02;
        registers[0x09] = 0x24;
        registers[STATUS_B as usize] = 0x02; // BCD, 24-hour
        registers[STATUS_D as usize] = 0x80; // VRT valid
        Self {
            registers,
            status_a_reads: VecDeque::new(),
            seconds_reads: VecDeque::new(),
            read_log: Vec::new(),
            update_waits: 0,
        }
    }

    fn set_date(&mut self, year: u8, month: u8, day: u8) {
        self.registers[0x09] = year;
        self.registers[0x08] = month;
        self.registers[0x07] = day;
    }
}

impl CmosIo for FakeCmos {
    fn read_register(&mut self, register: u8) -> u8 {
        self.read_log.push(register);
        match register {
            STATUS_A => self
                .status_a_reads
                .pop_front()
                .unwrap_or(self.registers[register as usize]),
            SECONDS => self
                .seconds_reads
                .pop_front()
                .unwrap_or(self.registers[register as usize]),
            _ => self.registers[register as usize],
        }
    }

    fn wait_for_update(&mut self) {
        self.update_waits += 1;
    }
}

#[test]
fn reads_bcd_24_hour_datetime_with_century_and_never_reads_status_c() {
    let mut cmos = FakeCmos::new();
    cmos.registers[0x04] = 0x23;
    cmos.registers[0x32] = 0x20;
    assert_eq!(
        read_with(&mut cmos, Some(0x32)),
        Ok(DateTime {
            year: 2024,
            month: 2,
            day: 29,
            hour: 23,
            minute: 34,
            second: 56,
        })
    );
    assert!(!cmos.read_log.contains(&0x0c));
    assert!(cmos.read_log.contains(&0x0d));
}

#[test]
fn decodes_binary_24_hour_fields() {
    let mut cmos = FakeCmos::new();
    cmos.registers[STATUS_B as usize] = 0x06; // binary, 24-hour
    cmos.registers[SECONDS as usize] = 59;
    cmos.registers[0x02] = 58;
    cmos.registers[0x04] = 0;
    cmos.registers[0x07] = 1;
    cmos.registers[0x08] = 1;
    cmos.registers[0x09] = 70;
    assert_eq!(
        read_with(&mut cmos, None),
        Ok(DateTime {
            year: 1970,
            month: 1,
            day: 1,
            hour: 0,
            minute: 58,
            second: 59,
        })
    );
}

#[test]
fn decodes_12_hour_am_pm_edges_in_bcd_and_binary() {
    for (mode_b, encoded_hour, expected) in [
        (0x00, 0x12, 0),  // BCD midnight
        (0x00, 0x92, 12), // BCD noon
        (0x00, 0x91, 23), // BCD 11 PM
        (0x04, 0x0c, 0),  // binary midnight
        (0x04, 0x8c, 12), // binary noon
        (0x04, 0x8b, 23), // binary 11 PM
        (0x00, 0x01, 1),  // BCD 1 AM
        (0x04, 0x01, 1),  // binary 1 AM
    ] {
        let mut cmos = FakeCmos::new();
        cmos.registers[STATUS_B as usize] = mode_b;
        cmos.registers[0x04] = encoded_hour;
        if mode_b & 0x04 != 0 {
            cmos.registers[SECONDS as usize] = 56;
            cmos.registers[0x02] = 34;
            cmos.registers[0x07] = 29;
            cmos.registers[0x08] = 2;
            cmos.registers[0x09] = 24;
        }
        let datetime = read_with(&mut cmos, None).unwrap();
        assert_eq!(
            datetime.hour, expected,
            "mode={mode_b:#x}, raw={encoded_hour:#x}"
        );
    }
}

#[test]
fn applies_fixed_two_digit_year_pivot_without_century() {
    for (raw_year, expected_year) in [(0x00, 2000), (0x69, 2069), (0x70, 1970), (0x99, 1999)] {
        let mut cmos = FakeCmos::new();
        cmos.registers[0x09] = raw_year;
        cmos.registers[0x07] = 0x28; // February 28 works in both leap and common years.
        assert_eq!(read_with(&mut cmos, None).unwrap().year, expected_year);
    }
}

#[test]
fn century_register_controls_leap_century_validation() {
    for (century, year, expected_full_year, valid) in [
        (0x19, 0x00, 1900, false),
        (0x20, 0x00, 2000, true),
        (0x21, 0x00, 2100, false),
        (0x24, 0x00, 2400, true),
    ] {
        let mut cmos = FakeCmos::new();
        cmos.registers[0x32] = century;
        cmos.set_date(year, 0x02, 0x29);
        let result = read_with(&mut cmos, Some(0x32));
        assert_eq!(result.is_ok(), valid, "century={century:#x}");
        if valid {
            assert_eq!(result.unwrap().year, expected_full_year);
        } else {
            assert_eq!(result, Err(RtcError::InvalidDateTime));
        }
    }
}

#[test]
fn rejects_binary_centuries_above_99_and_accepts_year_9999_boundary() {
    for century in [100, 254] {
        let mut cmos = FakeCmos::new();
        cmos.registers[STATUS_B as usize] = 0x06; // binary, 24-hour
        cmos.registers[0x09] = 99;
        cmos.registers[0x32] = century;
        cmos.registers[0x08] = 1;
        cmos.registers[0x07] = 1;
        assert_eq!(
            read_with(&mut cmos, Some(0x32)),
            Err(RtcError::InvalidEncoding),
            "century={century}"
        );
    }

    let mut boundary = FakeCmos::new();
    boundary.registers[STATUS_B as usize] = 0x06; // binary, 24-hour
    boundary.registers[0x09] = 99;
    boundary.registers[0x32] = 99;
    boundary.registers[SECONDS as usize] = 56;
    boundary.registers[0x02] = 34;
    boundary.registers[0x04] = 23;
    boundary.registers[0x08] = 1;
    boundary.registers[0x07] = 1;
    assert_eq!(read_with(&mut boundary, Some(0x32)).unwrap().year, 9999);
}

#[test]
fn rejects_invalid_bcd_digits_and_24_hour_pm_bit() {
    for (register, raw) in [
        (SECONDS, 0x6a),
        (0x02, 0x7a),
        (0x04, 0x2a),
        (0x07, 0x3a),
        (0x08, 0x1a),
        (0x09, 0x2a),
    ] {
        let mut cmos = FakeCmos::new();
        cmos.registers[register as usize] = raw;
        assert_eq!(read_with(&mut cmos, None), Err(RtcError::InvalidEncoding));
    }

    for binary in [false, true] {
        let mut cmos = FakeCmos::new();
        cmos.registers[STATUS_B as usize] = if binary { 0x06 } else { 0x02 };
        cmos.registers[0x04] = 0x80;
        assert_eq!(read_with(&mut cmos, None), Err(RtcError::InvalidEncoding));
    }
}

#[test]
fn rejects_zero_and_ff_century_values_and_bad_register_indices() {
    for raw_century in [0x00, 0xff] {
        let mut cmos = FakeCmos::new();
        cmos.registers[0x32] = raw_century;
        assert_eq!(
            read_with(&mut cmos, Some(0x32)),
            Err(RtcError::InvalidEncoding)
        );
    }

    for bad_register in 0..=0x0d_u8 {
        let mut cmos = FakeCmos::new();
        assert_eq!(
            read_with(&mut cmos, Some(bad_register)),
            Err(RtcError::InvalidCenturyRegister)
        );
        assert!(
            cmos.read_log.is_empty(),
            "invalid index must not perform I/O"
        );
    }

    for bad_register in [0x80, 0xff] {
        let mut cmos = FakeCmos::new();
        assert_eq!(
            read_with(&mut cmos, Some(bad_register)),
            Err(RtcError::InvalidCenturyRegister)
        );
        assert!(cmos.read_log.is_empty());
    }

    for supported_register in [0x0e, 0x7f] {
        let mut cmos = FakeCmos::new();
        cmos.registers[supported_register as usize] = 0x20;
        assert_eq!(
            read_with(&mut cmos, Some(supported_register)).unwrap().year,
            2024
        );
        assert!(cmos.read_log.contains(&supported_register));
    }
}

#[test]
fn rejects_impossible_dates_and_time_fields() {
    for (month, day) in [
        (0x00, 0x01),
        (0x13, 0x01),
        (0x04, 0x31),
        (0x02, 0x30),
        (0x00, 0x00),
    ] {
        let mut cmos = FakeCmos::new();
        cmos.set_date(0x24, month, day);
        assert_eq!(read_with(&mut cmos, None), Err(RtcError::InvalidDateTime));
    }

    for (register, raw) in [(0x04, 0x24), (0x02, 0x60), (SECONDS, 0x60)] {
        let mut cmos = FakeCmos::new();
        cmos.registers[register as usize] = raw;
        assert_eq!(read_with(&mut cmos, None), Err(RtcError::InvalidDateTime));
    }
}

#[test]
fn status_d_vrt_and_status_b_set_fail_closed() {
    let mut invalid_vrt = FakeCmos::new();
    invalid_vrt.registers[STATUS_D as usize] = 0x00;
    assert_eq!(
        read_with(&mut invalid_vrt, None),
        Err(RtcError::InvalidRtcState)
    );

    let mut updates_disabled = FakeCmos::new();
    updates_disabled.registers[STATUS_B as usize] |= 0x80;
    assert_eq!(
        read_with(&mut updates_disabled, None),
        Err(RtcError::UpdatesDisabled)
    );
}

#[test]
fn waits_through_uip_then_times_out_at_a_strict_bound() {
    let mut cmos = FakeCmos::new();
    cmos.status_a_reads.extend([0x80, 0x80, 0x00, 0x00]);
    assert!(read_with(&mut cmos, None).is_ok());
    assert_eq!(
        &cmos.read_log[..6],
        &[SECONDS, STATUS_A, STATUS_A, STATUS_A, SECONDS, 0x02]
    );
    assert_eq!(cmos.update_waits, 3);

    let mut stuck = FakeCmos::new();
    stuck.registers[STATUS_A as usize] = 0x80;
    assert_eq!(read_with(&mut stuck, None), Err(RtcError::UpdateTimeout));
    assert_eq!(stuck.read_log.len(), 4097);
    assert_eq!(stuck.read_log[0], SECONDS);
    assert!(stuck.read_log[1..]
        .iter()
        .all(|register| *register == STATUS_A));
    assert_eq!(stuck.update_waits, 4096);
}

#[test]
fn retries_when_seconds_change_or_uip_reasserts_during_snapshot() {
    let mut seconds_changed = FakeCmos::new();
    seconds_changed
        .seconds_reads
        .extend([0x59, 0x00, 0x00, 0x00, 0x00]);
    assert!(read_with(&mut seconds_changed, None).is_ok());
    assert_eq!(
        seconds_changed
            .read_log
            .iter()
            .filter(|&&r| r == SECONDS)
            .count(),
        5
    );

    let mut uip_reasserted = FakeCmos::new();
    uip_reasserted
        .status_a_reads
        .extend([0x00, 0x80, 0x00, 0x00]);
    assert!(read_with(&mut uip_reasserted, None).is_ok());
    assert_eq!(
        uip_reasserted
            .read_log
            .iter()
            .filter(|&&r| r == STATUS_A)
            .count(),
        4
    );
}

#[test]
fn reports_unstable_after_all_snapshot_attempts() {
    let mut cmos = FakeCmos::new();
    for _ in 0..8 {
        cmos.seconds_reads.extend([0x59, 0x00]);
    }
    assert_eq!(read_with(&mut cmos, None), Err(RtcError::Unstable));
    assert_eq!(cmos.read_log.iter().filter(|&&r| r == SECONDS).count(), 16);
}

#[test]
fn converts_gregorian_dates_to_epoch_seconds_and_rejects_pre_epoch() {
    assert_eq!(
        DateTime {
            year: 1970,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0
        }
        .seconds_since_1970(),
        Ok(0)
    );
    assert_eq!(
        DateTime {
            year: 1970,
            month: 12,
            day: 31,
            hour: 23,
            minute: 59,
            second: 59
        }
        .seconds_since_1970(),
        Ok(31_535_999)
    );
    assert_eq!(
        DateTime {
            year: 2000,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0
        }
        .seconds_since_1970(),
        Ok(946_684_800)
    );
    assert_eq!(
        DateTime {
            year: 1969,
            month: 12,
            day: 31,
            hour: 23,
            minute: 59,
            second: 59
        }
        .seconds_since_1970(),
        Err(RtcError::BeforeUnixEpoch)
    );
    assert_eq!(
        DateTime {
            year: 2023,
            month: 2,
            day: 29,
            hour: 0,
            minute: 0,
            second: 0
        }
        .seconds_since_1970(),
        Err(RtcError::InvalidDateTime)
    );
}
