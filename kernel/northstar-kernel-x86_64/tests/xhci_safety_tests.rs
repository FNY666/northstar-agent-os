#[path = "../src/xhci_safety.rs"]
mod xhci_safety;

use std::cell::RefCell;
use xhci_safety::{
    event_port_id, portsc_acknowledgement_value, stop_controller_sequence, ConnectionState,
    ControllerStopStatus, DeviceConnection, ReconnectGate, ReconnectState, RootPortTopology,
    PORTSC_CCS, PORTSC_CHANGE_MASK, PORTSC_PED,
};

#[test]
fn first_detach_latches_disconnected_and_rejects_future_io() {
    let mut device = DeviceConnection::connected();
    assert!(device.can_submit_io());
    assert!(!device.observe_port_connected(true));
    assert!(device.observe_port_connected(false));
    assert!(!device.can_submit_io());
    assert!(!device.observe_port_connected(false));
    assert!(!device.observe_port_connected(true));
    assert_eq!(device.state(), ConnectionState::Disconnected);
}

#[test]
fn reconnect_topology_accepts_only_the_original_single_root_port() {
    let mut topology = RootPortTopology::empty();
    assert!(!topology.is_single(5));
    topology.observe_connected(5);
    assert!(topology.is_single(5));
    assert!(!topology.is_single(6));

    topology.observe_connected(6);
    assert_eq!(topology, RootPortTopology::Multiple);
    assert!(!topology.is_single(5));
    topology.observe_connected(5);
    assert_eq!(topology, RootPortTopology::Multiple);
}

#[test]
fn explicit_disable_is_terminal_until_fresh_enumeration() {
    let mut device = DeviceConnection::connected();
    device.disable();
    assert!(!device.can_submit_io());
    assert!(!device.observe_port_connected(true));
    assert_eq!(device.state(), ConnectionState::Disconnected);
}

#[test]
fn port_status_event_extracts_only_nonzero_port_id_from_parameter() {
    const EVENT_TYPE: u32 = 34;
    assert_eq!(event_port_id(EVENT_TYPE, EVENT_TYPE, (5u64) << 24), Some(5));
    assert_eq!(event_port_id(EVENT_TYPE, EVENT_TYPE, 0), None);
    assert_eq!(event_port_id(32, EVENT_TYPE, (5u64) << 24), None);
}

#[test]
fn portsc_ack_value_preserves_ro_and_rw_state_without_disabling_port() {
    let portsc = PORTSC_CCS
        | PORTSC_PED
        | (1 << 4)
        | (1 << 3)
        | (3 << 5)
        | (1 << 9)
        | (3 << 10)
        | (2 << 14)
        | (1 << 16)
        | (1 << 17)
        | (1 << 21)
        | (1 << 24)
        | (1 << 25)
        | (1 << 28)
        | (1 << 30);
    let write_value = portsc_acknowledgement_value(portsc);
    assert_eq!(
        write_value & PORTSC_CHANGE_MASK,
        portsc & PORTSC_CHANGE_MASK
    );
    assert_eq!(
        write_value & PORTSC_PED,
        0,
        "PED is RW1C but must not be echoed"
    );
    assert_eq!(
        write_value & ((1 << 0) | (1 << 3) | (0x0f << 10) | (1 << 30)),
        portsc & ((1 << 0) | (1 << 3) | (0x0f << 10) | (1 << 30))
    );
    assert_eq!(
        write_value & ((0x0f << 5) | (1 << 9) | (0x03 << 14) | (0x07 << 25)),
        portsc & ((0x0f << 5) | (1 << 9) | (0x03 << 14) | (0x07 << 25))
    );
    assert_eq!(
        write_value & ((1 << 4) | (1 << 16) | (1 << 24) | (1 << 28)),
        0,
        "RW1S, RW latch, and reserved-zero bits must not be echoed"
    );
}

#[test]
fn controller_halt_is_observed_before_bus_master_is_cleared() {
    let order = RefCell::new(Vec::new());
    let status = stop_controller_sequence(
        || order.borrow_mut().push("request-stop"),
        || {
            order.borrow_mut().push("observe-halted");
            true
        },
        || {
            order.borrow_mut().push("clear-bus-master");
            true
        },
    );
    assert_eq!(
        status,
        ControllerStopStatus {
            halted: true,
            bus_master_disabled: true,
        }
    );
    assert_eq!(
        *order.borrow(),
        ["request-stop", "observe-halted", "clear-bus-master"]
    );
}

#[test]
fn halt_timeout_is_fail_closed_and_never_clears_bus_master() {
    let order = RefCell::new(Vec::new());
    let status = stop_controller_sequence(
        || order.borrow_mut().push("request-stop"),
        || {
            order.borrow_mut().push("observe-halted-timeout");
            false
        },
        || {
            order.borrow_mut().push("clear-bus-master");
            true
        },
    );
    assert_eq!(
        status,
        ControllerStopStatus {
            halted: false,
            bus_master_disabled: false,
        }
    );
    assert_eq!(*order.borrow(), ["request-stop", "observe-halted-timeout"]);
}

#[test]
fn pci_readback_failure_does_not_claim_bus_master_was_disabled() {
    let status = stop_controller_sequence(|| {}, || true, || false);
    assert!(status.halted);
    assert!(!status.bus_master_disabled);
}

#[test]
fn reconnect_requires_both_halt_and_bus_master_readback() {
    for status in [
        ControllerStopStatus {
            halted: false,
            bus_master_disabled: false,
        },
        ControllerStopStatus {
            halted: true,
            bus_master_disabled: false,
        },
        ControllerStopStatus {
            halted: false,
            bus_master_disabled: true,
        },
    ] {
        let mut gate = ReconnectGate::disabled();
        assert!(!gate.arm(status));
        assert_eq!(gate.state(), ReconnectState::Blocked);
        assert!(!gate.may_reinitialize());
        assert!(!gate.begin_scan());
    }

    let mut gate = ReconnectGate::disabled();
    assert!(gate.arm(ControllerStopStatus {
        halted: true,
        bus_master_disabled: true,
    }));
    assert_eq!(gate.state(), ReconnectState::Waiting);
    assert!(gate.begin_scan());
}

#[test]
fn reconnect_scan_backoff_is_bounded_and_never_opens_blocked_gate() {
    let mut gate = ReconnectGate::disabled();
    assert!(gate.arm(ControllerStopStatus {
        halted: true,
        bus_master_disabled: true,
    }));

    let mut scans = 0;
    for _ in 0..20_000 {
        if gate.begin_scan() {
            scans += 1;
            gate.defer_scan();
        }
    }
    assert!(scans > 1, "bounded backoff must eventually rescan");

    gate.block();
    for _ in 0..1_000 {
        assert!(!gate.begin_scan());
    }
    assert_eq!(gate.state(), ReconnectState::Blocked);
}
