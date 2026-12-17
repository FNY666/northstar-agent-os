//! Deterministic DHCPv4 lease clock and bounded T1/T2 retry state machine.
//!
//! The caller supplies monotonic 100 Hz ticks. All elapsed comparisons are relative
//! to the acquisition tick and use wrapping subtraction, so a u64 clock wrap is safe
//! for every DHCPv4 lease duration.

pub const TICKS_PER_SECOND: u64 = 100;
pub const MAX_RETRIES_PER_PHASE: u8 = 5;
const MAX_BACKOFF_SECONDS: u64 = 8;

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Unconfigured = 0,
    Bound = 1,
    Renewing = 2,
    Rebinding = 3,
    Expired = 4,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    None,
    SendRenewal,
    SendRebind,
    Expire,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeaseClock {
    state: State,
    acquired_at_ticks: u64,
    lease_seconds: u32,
    t1_seconds: u32,
    t2_seconds: u32,
    next_retry_elapsed_ticks: u64,
    retries_in_phase: u8,
}

impl LeaseClock {
    pub const fn new() -> Self {
        Self {
            state: State::Unconfigured,
            acquired_at_ticks: 0,
            lease_seconds: 0,
            t1_seconds: 0,
            t2_seconds: 0,
            next_retry_elapsed_ticks: 0,
            retries_in_phase: 0,
        }
    }

    pub fn bind(
        &mut self,
        now_ticks: u64,
        lease_seconds: u32,
        t1_seconds: Option<u32>,
        t2_seconds: Option<u32>,
    ) -> bool {
        if lease_seconds == 0 {
            return false;
        }
        let (t1_seconds, t2_seconds) = normalized_timers(lease_seconds, t1_seconds, t2_seconds);
        self.state = State::Bound;
        self.acquired_at_ticks = now_ticks;
        self.lease_seconds = lease_seconds;
        self.t1_seconds = t1_seconds;
        self.t2_seconds = t2_seconds;
        self.next_retry_elapsed_ticks = 0;
        self.retries_in_phase = 0;
        true
    }

    pub const fn state(&self) -> State {
        self.state
    }

    pub const fn t1_seconds(&self) -> u32 {
        self.t1_seconds
    }

    pub const fn t2_seconds(&self) -> u32 {
        self.t2_seconds
    }

    pub const fn retries_in_phase(&self) -> u8 {
        self.retries_in_phase
    }

    pub fn elapsed_ticks(&self, now_ticks: u64) -> u64 {
        now_ticks.wrapping_sub(self.acquired_at_ticks)
    }

    pub fn remaining_seconds(&self, now_ticks: u64) -> u32 {
        if self.state == State::Unconfigured || self.state == State::Expired {
            return 0;
        }
        let elapsed = self.elapsed_ticks(now_ticks);
        let total = (self.lease_seconds as u64).saturating_mul(TICKS_PER_SECOND);
        if elapsed >= total {
            return 0;
        }
        let remaining_ticks = total - elapsed;
        ((remaining_ticks + TICKS_PER_SECOND - 1) / TICKS_PER_SECOND) as u32
    }

    /// Advance one bounded state-machine step. Each returned send action represents
    /// exactly one packet attempt; the caller performs no wait or retry loop here.
    pub fn step(&mut self, now_ticks: u64) -> Action {
        if !matches!(
            self.state,
            State::Bound | State::Renewing | State::Rebinding
        ) {
            return Action::None;
        }
        let elapsed_ticks = self.elapsed_ticks(now_ticks);
        let elapsed_seconds = elapsed_ticks / TICKS_PER_SECOND;
        if elapsed_seconds >= self.lease_seconds as u64 {
            self.state = State::Expired;
            self.retries_in_phase = 0;
            return Action::Expire;
        }

        if self.state == State::Bound && elapsed_ticks >= ticks(self.t1_seconds) {
            self.state = State::Renewing;
            self.retries_in_phase = 0;
            self.next_retry_elapsed_ticks = elapsed_ticks;
        }
        if self.state == State::Renewing && elapsed_ticks >= ticks(self.t2_seconds) {
            self.state = State::Rebinding;
            self.retries_in_phase = 0;
            self.next_retry_elapsed_ticks = elapsed_ticks;
        }

        if elapsed_ticks < self.next_retry_elapsed_ticks
            || self.retries_in_phase >= MAX_RETRIES_PER_PHASE
        {
            return Action::None;
        }
        self.retries_in_phase += 1;
        let exponent = (self.retries_in_phase - 1).min(3) as u32;
        let delay_seconds = (1u64 << exponent).min(MAX_BACKOFF_SECONDS);
        self.next_retry_elapsed_ticks =
            elapsed_ticks.saturating_add(delay_seconds.saturating_mul(TICKS_PER_SECOND));
        match self.state {
            State::Renewing => Action::SendRenewal,
            State::Rebinding => Action::SendRebind,
            State::Unconfigured | State::Bound | State::Expired => Action::None,
        }
    }

    pub fn mark_expired(&mut self) {
        if self.state != State::Unconfigured {
            self.state = State::Expired;
        }
        self.retries_in_phase = 0;
    }

    #[cfg(test)]
    pub fn retry_deadline_elapsed_ticks(&self) -> u64 {
        self.next_retry_elapsed_ticks
    }
}

impl Default for LeaseClock {
    fn default() -> Self {
        Self::new()
    }
}

pub fn normalized_timers(
    lease_seconds: u32,
    t1_seconds: Option<u32>,
    t2_seconds: Option<u32>,
) -> (u32, u32) {
    if lease_seconds <= 1 {
        return (0, 0);
    }
    if lease_seconds == 2 {
        return (0, 1);
    }
    let max_t2 = lease_seconds - 1;
    let default_t1 = (lease_seconds / 2).clamp(1, max_t2.saturating_sub(1).max(1));
    let default_t2 =
        ((lease_seconds as u64 * 7) / 8).clamp((default_t1 + 1) as u64, max_t2 as u64) as u32;
    match (t1_seconds, t2_seconds) {
        (Some(t1), Some(t2)) if t1 < t2 && t2 < lease_seconds => (t1, t2),
        (Some(t1), None) if t1 < default_t2 && default_t2 < lease_seconds => (t1, default_t2),
        (None, Some(t2)) if default_t1 < t2 && t2 < lease_seconds => (default_t1, t2),
        (None, Some(t2)) if t2 > 1 && t2 < lease_seconds => (default_t1.min(t2 - 1).max(1), t2),
        _ => (default_t1, default_t2),
    }
}

const fn ticks(seconds: u32) -> u64 {
    (seconds as u64).saturating_mul(TICKS_PER_SECOND)
}

#[cfg(test)]
mod tests {
    use super::{Action, LeaseClock, State, TICKS_PER_SECOND};

    fn at(seconds: u64) -> u64 {
        seconds * TICKS_PER_SECOND
    }

    #[test]
    fn defaults_t1_t2_and_returns_rounded_remaining_lease() {
        let mut clock = LeaseClock::new();
        assert!(clock.bind(100, 20, None, None));
        assert_eq!((clock.t1_seconds(), clock.t2_seconds()), (10, 17));
        assert_eq!(clock.remaining_seconds(100), 20);
        assert_eq!(clock.remaining_seconds(100 + at(19) + 1), 1);
        assert_eq!(clock.remaining_seconds(100 + at(20)), 0);
    }

    #[test]
    fn renewal_retries_back_off_then_switch_to_broadcast_rebind() {
        let mut clock = LeaseClock::new();
        clock.bind(0, 20, None, None);
        assert_eq!(clock.step(at(9)), Action::None);
        assert_eq!(clock.step(at(10)), Action::SendRenewal);
        assert_eq!(clock.state(), State::Renewing);
        assert_eq!(clock.step(at(10) + 99), Action::None);
        assert_eq!(clock.step(at(11)), Action::SendRenewal);
        assert_eq!(clock.step(at(12)), Action::None);
        assert_eq!(clock.step(at(13)), Action::SendRenewal);
        assert_eq!(clock.step(at(17)), Action::SendRebind);
        assert_eq!(clock.state(), State::Rebinding);
        assert_eq!(clock.retries_in_phase(), 1);
    }

    #[test]
    fn retries_are_finite_in_each_phase_but_expiry_is_always_enforced() {
        let mut clock = LeaseClock::new();
        clock.bind(0, 100, Some(1), Some(90));
        let mut now = at(1);
        for _ in 0..5 {
            assert_eq!(clock.step(now), Action::SendRenewal);
            now = clock.retry_deadline_elapsed_ticks();
        }
        assert_eq!(clock.retries_in_phase(), 5);
        assert_eq!(clock.step(now), Action::None);
        assert_eq!(clock.step(at(90)), Action::SendRebind);
        assert_eq!(clock.step(at(100)), Action::Expire);
        assert_eq!(clock.state(), State::Expired);
        assert_eq!(clock.remaining_seconds(at(100)), 0);
    }

    #[test]
    fn renewal_ack_rebinds_clock_and_server_timers_are_validated() {
        let mut clock = LeaseClock::new();
        assert!(clock.bind(100, 30, Some(8), Some(25)));
        assert_eq!((clock.t1_seconds(), clock.t2_seconds()), (8, 25));
        assert!(clock.bind(500, 30, Some(27), Some(4)));
        assert_eq!((clock.t1_seconds(), clock.t2_seconds()), (15, 26));
        assert_eq!(clock.state(), State::Bound);
        assert_eq!(clock.remaining_seconds(500), 30);
    }

    #[test]
    fn partial_server_timers_are_preserved_when_individually_valid() {
        assert_eq!(super::normalized_timers(100, Some(20), None), (20, 87));
        assert_eq!(super::normalized_timers(100, None, Some(75)), (50, 75));
        assert_eq!(super::normalized_timers(100, Some(90), None), (50, 87));
        assert_eq!(super::normalized_timers(100, Some(20), Some(10)), (50, 87));
    }

    #[test]
    fn wrapping_monotonic_clock_keeps_elapsed_time_correct() {
        let mut clock = LeaseClock::new();
        let start = u64::MAX - 50;
        clock.bind(start, 20, None, None);
        assert_eq!(clock.remaining_seconds(start.wrapping_add(at(9))), 11);
        assert_eq!(clock.step(start.wrapping_add(at(10))), Action::SendRenewal);
        assert_eq!(clock.step(start.wrapping_add(at(17))), Action::SendRebind);
        assert_eq!(clock.step(start.wrapping_add(at(20))), Action::Expire);
    }
}
