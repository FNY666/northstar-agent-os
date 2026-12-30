#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionState {
    Connected,
    Disconnected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceConnection {
    state: ConnectionState,
}

impl DeviceConnection {
    pub const fn connected() -> Self {
        Self {
            state: ConnectionState::Connected,
        }
    }

    pub const fn can_submit_io(self) -> bool {
        matches!(self.state, ConnectionState::Connected)
    }

    #[cfg(test)]
    pub const fn state(self) -> ConnectionState {
        self.state
    }

    /// Latch the first observed detach. Reconnection requires a fresh enumeration.
    pub fn observe_port_connected(&mut self, connected: bool) -> bool {
        if matches!(self.state, ConnectionState::Connected) && !connected {
            self.state = ConnectionState::Disconnected;
            true
        } else {
            false
        }
    }

    pub fn disable(&mut self) {
        self.state = ConnectionState::Disconnected;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootPortTopology {
    Empty,
    Single(u8),
    Multiple,
}

impl RootPortTopology {
    pub const fn empty() -> Self {
        Self::Empty
    }

    pub fn observe_connected(&mut self, port: u8) {
        *self = match *self {
            Self::Empty => Self::Single(port),
            Self::Single(_) | Self::Multiple => Self::Multiple,
        };
    }

    pub const fn is_single(self, expected_port: u8) -> bool {
        matches!(self, Self::Single(port) if port == expected_port)
    }
}

pub const PORTSC_CCS: u32 = 1 << 0;
#[cfg(test)]
pub const PORTSC_PED: u32 = 1 << 1;
pub const PORTSC_CHANGE_MASK: u32 = 0x7f << 17;
const PORTSC_READ_ONLY_MASK: u32 = (1 << 0) | (1 << 3) | (0x0f << 10) | (1 << 30);
const PORTSC_READ_WRITE_STATE_MASK: u32 = (0x0f << 5) | (1 << 9) | (0x03 << 14) | (0x07 << 25);

/// Value suitable for acknowledging PORTSC change bits without echoing PED's
/// write-one-to-disable bit or changing writable link, power, indicator, or wake state.
pub const fn portsc_acknowledgement_value(portsc: u32) -> u32 {
    (portsc & PORTSC_READ_ONLY_MASK)
        | (portsc & PORTSC_READ_WRITE_STATE_MASK)
        | (portsc & PORTSC_CHANGE_MASK)
}

/// Port Status Change Event TRBs carry Port ID in parameter bits 24..31.
pub const fn event_port_id(
    event_type: u32,
    port_status_event_type: u32,
    parameter: u64,
) -> Option<u8> {
    if event_type != port_status_event_type {
        return None;
    }
    let port = ((parameter >> 24) & 0xff) as u8;
    if port == 0 {
        None
    } else {
        Some(port)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControllerStopStatus {
    pub halted: bool,
    pub bus_master_disabled: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconnectState {
    Disabled,
    Waiting,
    Blocked,
}

/// Gates xHCI DMA reuse on a positively verified halt and PCI BME readback.
/// Backoff is measured in caller poll ticks and is capped to keep each scan bounded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconnectGate {
    state: ReconnectState,
    countdown: u16,
    next_delay: u16,
}

impl ReconnectGate {
    const MAX_DELAY: u16 = 128;

    pub const fn disabled() -> Self {
        Self {
            state: ReconnectState::Disabled,
            countdown: 0,
            next_delay: 1,
        }
    }

    pub fn arm(&mut self, status: ControllerStopStatus) -> bool {
        if status.halted && status.bus_master_disabled {
            self.state = ReconnectState::Waiting;
            self.countdown = 0;
            self.next_delay = 1;
            true
        } else {
            self.block();
            false
        }
    }

    pub const fn may_reinitialize(self) -> bool {
        matches!(self.state, ReconnectState::Waiting)
    }

    #[cfg(test)]
    pub const fn state(self) -> ReconnectState {
        self.state
    }

    /// Returns true only when a root-port scan is due.
    pub fn begin_scan(&mut self) -> bool {
        if !self.may_reinitialize() {
            return false;
        }
        if self.countdown != 0 {
            self.countdown -= 1;
            return false;
        }
        true
    }

    pub fn defer_scan(&mut self) {
        if !self.may_reinitialize() {
            return;
        }
        self.countdown = self.next_delay;
        self.next_delay = self.next_delay.saturating_mul(2).min(Self::MAX_DELAY);
    }

    pub fn block(&mut self) {
        self.state = ReconnectState::Blocked;
        self.countdown = 0;
    }
}

/// Enforce the only safe ordering: request stop, observe HCH, then clear BME.
pub fn stop_controller_sequence(
    request_stop: impl FnOnce(),
    wait_until_halted: impl FnOnce() -> bool,
    clear_bus_master: impl FnOnce() -> bool,
) -> ControllerStopStatus {
    request_stop();
    if !wait_until_halted() {
        return ControllerStopStatus {
            halted: false,
            bus_master_disabled: false,
        };
    }
    ControllerStopStatus {
        halted: true,
        bus_master_disabled: clear_bus_master(),
    }
}
