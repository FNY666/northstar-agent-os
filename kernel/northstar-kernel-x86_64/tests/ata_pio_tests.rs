#![allow(dead_code)]

#[path = "../src/ata_pio.rs"]
mod ata_pio;
#[path = "../src/x86_clock.rs"]
mod x86_clock;

#[test]
fn tsc_counter_wrap_and_multiple_rollovers_are_monotonic() {
    let start = u64::MAX - 2;
    assert_eq!(x86_clock::elapsed_ticks(start, u64::MAX), 2);
    assert_eq!(x86_clock::elapsed_ticks(start, 0), 3);
    assert_eq!(x86_clock::elapsed_ticks(start, start.wrapping_add(3)), 3);
    assert_eq!(x86_clock::elapsed_ticks(start, start.wrapping_add(2 * 65_536)), 2 * 65_536);
}

#[test]
fn tsc_wrap_delta_and_constant_bound_contract() {
    assert_eq!(ata_pio::MAX_STATUS_POLLS, 64_000_000);
    assert_eq!(x86_clock::elapsed_ticks(123, 123), 0);
}

#[test]
fn device_errors_are_returned_before_timeout() {
    let start = std::time::Instant::now();
    let error = ata_pio::wait_status_with(|| 0x41, || 0x84, ata_pio::WaitPhase::WriteComplete, ata_pio::StatusCondition::CommandComplete).unwrap_err();
    assert!(start.elapsed().as_secs() < 2);
    assert_eq!(error, ata_pio::AtaError::DeviceError { status: 0x41, error: 0x84 });
}

#[test]
fn device_fault_is_returned_before_timeout() {
    let start = std::time::Instant::now();
    let error = ata_pio::wait_status_with(|| 0x20, || 0, ata_pio::WaitPhase::FlushComplete, ata_pio::StatusCondition::CommandComplete).unwrap_err();
    assert!(start.elapsed().as_secs() < 2);
    assert_eq!(error, ata_pio::AtaError::DeviceFault { status: 0x20 });
}

#[test]
fn ready_with_data_request_does_not_finish_command_wait() {
    let mut polls = 0;
    let status = ata_pio::wait_status_with(|| { polls += 1; if polls == 1 { 0x48 } else { 0x40 } }, || 0, ata_pio::WaitPhase::CommandReady, ata_pio::StatusCondition::CommandComplete).unwrap();
    assert_eq!(status, 0x40);
    assert_eq!(polls, 2);
}

#[test]
fn tsc_deadline_and_poll_backstop_are_bounded() {
    assert_eq!(ata_pio::MAX_STATUS_POLLS, 64_000_000);
    let start = 1000u64;
    let mut clock = start;
    let mut polls = 0;
    while polls < ata_pio::MAX_STATUS_POLLS && x86_clock::elapsed_ticks(start, clock) < 8_000_000 {
        polls += 1;
        clock = start.wrapping_add(polls as u64);
        assert_eq!(x86_clock::elapsed_ticks(start, clock), polls as u64);
    }
    assert_eq!(polls, 8_000_000);
    assert_eq!(x86_clock::elapsed_ticks(start, clock), 8_000_000);
}
