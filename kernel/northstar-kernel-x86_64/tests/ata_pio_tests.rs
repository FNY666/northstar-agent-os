#![allow(dead_code)]

#[path = "../src/ata_pio.rs"]
mod ata_pio;
#[path = "../src/host_wait.rs"]
mod host_wait;

#[test]
fn status_wait_poll_budget_is_bounded() {
    let mut polls = 0;
    let mut error_reads = 0;
    let result = ata_pio::wait_status_with(
        || {
            polls += 1;
            0x40
        },
        || {
            error_reads += 1;
            0x5a
        },
        ata_pio::WaitPhase::WriteData,
        ata_pio::StatusCondition::DataRequest,
    );
    assert_eq!(
        result,
        Err(ata_pio::AtaError::Timeout {
            phase: ata_pio::WaitPhase::WriteData,
            last_status: 0x40,
            last_error: 0x5a,
            polls: ata_pio::MAX_STATUS_POLLS as u32,
        })
    );
    assert_eq!(polls, ata_pio::MAX_STATUS_POLLS);
    assert_eq!(error_reads, 1);
}

#[test]
fn device_errors_are_returned_before_timeout() {
    let start = std::time::Instant::now();
    let mut error_reads = 0;
    let error = ata_pio::wait_status_with(
        || 0x41,
        || {
            error_reads += 1;
            0x84
        },
        ata_pio::WaitPhase::WriteComplete,
        ata_pio::StatusCondition::CommandComplete,
    )
    .unwrap_err();
    assert!(start.elapsed().as_secs() < 2);
    assert_eq!(error, ata_pio::AtaError::DeviceError { status: 0x41, error: 0x84 });
    assert_eq!(error_reads, 1);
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
fn host_wait_policy_suppresses_timer_preemption_only_after_initialization() {
    // This module is the sole owner of these test-process globals.
    assert!(!host_wait::suppress_timer_reschedule());
    assert!(!host_wait::yield_to_host());
    host_wait::initialize();
    assert!(!host_wait::suppress_timer_reschedule());
    assert!(!host_wait::yield_to_host());
    host_wait::set_test_activity(true);
    assert!(host_wait::suppress_timer_reschedule());
    assert!(!host_wait::yield_to_host());
    host_wait::set_test_activity(false);
    assert!(!host_wait::suppress_timer_reschedule());
}
