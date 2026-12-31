//! Bounded IPv4 TCP segment parsing and construction; no sockets or allocation.

pub const HEADER_BYTES: usize = 20;
pub const MAX_PAYLOAD_BYTES: usize = 96;
pub const MAX_SEGMENT_BYTES: usize = HEADER_BYTES + MAX_PAYLOAD_BYTES;
/// Legacy poll interval retained for bounded persist probing.
pub const RETRY_POLL_LIMIT: u32 = 10_000_000;
pub const MAX_RETRANSMISSIONS: u8 = 3;
/// Allows one client retry plus scheduling skew before an accepted idle slot expires.
pub const SERVER_IDLE_POLL_LIMIT: u32 = RETRY_POLL_LIMIT + RETRY_POLL_LIMIT / 2;
/// Northstar's fixed send MSS; smaller peer windows further reduce each segment.
pub const MSS_BYTES: usize = 64;
/// Maximum application byte stream held by one OS_ROOT-owned user TCP socket.
pub const MAX_STREAM_BYTES: usize = 8 * 1024;
/// The interactive shell's existing echo/server commands remain intentionally small.
pub const MAX_SHELL_STREAM_BYTES: usize = 512;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;
pub const URG: u8 = 0x20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Truncated,
    InvalidHeaderLength,
    InvalidLength,
    InvalidChecksum,
    PayloadTooLarge,
    OutputBufferTooSmall,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Segment<'a> {
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence: u32,
    pub acknowledgement: u32,
    pub flags: u8,
    pub window: u16,
    pub payload: &'a [u8],
}

pub const SEND_WINDOW_SEGMENTS: usize = 16;
pub const SEND_WINDOW_BYTES: usize = SEND_WINDOW_SEGMENTS * MSS_BYTES;

const fn min_usize(left: usize, right: usize) -> usize {
    if left < right {
        left
    } else {
        right
    }
}

const fn max_usize(left: usize, right: usize) -> usize {
    if left > right {
        left
    } else {
        right
    }
}

/// RFC 6928's IW10 proposal, bounded by the standard formula and this MSS.
pub const INITIAL_CONGESTION_WINDOW_BYTES: usize =
    min_usize(10 * MSS_BYTES, max_usize(2 * MSS_BYTES, 14_600));
/// No scaling option is negotiated, so congestion state is bounded by the
/// largest peer window representable by the TCP header.
pub const MAX_CONGESTION_WINDOW_BYTES: usize = u16::MAX as usize;
const SERIAL_HALF_RANGE: u32 = 1 << 31;
pub const TCP_TICK_HZ: u64 = 100;
pub const RTO_MIN_TICKS: u64 = TCP_TICK_HZ;
/// Start conservatively at three seconds; valid RTT samples can lower this to
/// the one-second minimum once the path has been measured.
pub const RTO_INITIAL_TICKS: u64 = RTO_AFTER_SYN_TIMEOUT_TICKS;
pub const RTO_MAX_TICKS: u64 = TCP_TICK_HZ * 60;
pub const RTO_AFTER_SYN_TIMEOUT_TICKS: u64 = TCP_TICK_HZ * 3;
/// Persist probes use the current RTO as their first elapsed-time interval.
pub const PERSIST_INITIAL_TICKS: u64 = RTO_INITIAL_TICKS;
/// Exponential persist backoff is capped at the maximum supported RTO.
pub const PERSIST_MAX_TICKS: u64 = RTO_MAX_TICKS;

/// SYN/FIN consume sequence space even at a zero window; persist data probes
/// use their own timer and must not arm the ordinary retransmission timer.
pub const fn should_arm_retransmission_timer(flags: u8, peer_window: u16) -> bool {
    flags & (SYN | FIN) != 0 || peer_window != 0
}

/// Sum of each remaining RTO deadline through the final timeout after the
/// configured number of retransmissions, with each interval capped at 60 s.
pub const fn retry_lifetime_ticks(
    current_rto_ticks: u64,
    retries_already_sent: u8,
    max_retransmissions: u8,
) -> u64 {
    if retries_already_sent > max_retransmissions {
        return 0;
    }
    let mut interval = if current_rto_ticks < RTO_MIN_TICKS {
        RTO_MIN_TICKS
    } else if current_rto_ticks > RTO_MAX_TICKS {
        RTO_MAX_TICKS
    } else {
        current_rto_ticks
    };
    let mut remaining_intervals = (max_retransmissions - retries_already_sent) as u16 + 1;
    let mut lifetime = 0u64;
    while remaining_intervals != 0 {
        lifetime = lifetime.saturating_add(interval);
        let doubled = interval.saturating_mul(2);
        interval = if doubled > RTO_MAX_TICKS {
            RTO_MAX_TICKS
        } else {
            doubled
        };
        remaining_intervals -= 1;
    }
    lifetime
}

/// Maximum no-RTT-sample TCP retry schedule: 1 + 2 + 4 + 8 seconds.
pub const MAX_RETRY_LIFETIME_TICKS: u64 =
    retry_lifetime_ticks(RTO_INITIAL_TICKS, 0, MAX_RETRANSMISSIONS);
/// Strict ceiling when the estimator has reached the RFC-permitted 60-second cap.
pub const TCP_MAX_RETRY_LIFETIME_TICKS: u64 =
    retry_lifetime_ticks(RTO_MAX_TICKS, 0, MAX_RETRANSMISSIONS);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PersistTimer {
    armed: bool,
    last_probe_ticks: u64,
    interval_ticks: u64,
}

impl PersistTimer {
    pub const fn new() -> Self {
        Self {
            armed: false,
            last_probe_ticks: 0,
            interval_ticks: PERSIST_INITIAL_TICKS,
        }
    }

    pub const fn is_armed(&self) -> bool {
        self.armed
    }

    pub const fn interval_ticks(&self) -> u64 {
        self.interval_ticks
    }

    pub fn arm(&mut self, now_ticks: u64, initial_interval_ticks: u64) {
        if !self.armed {
            self.armed = true;
            self.last_probe_ticks = now_ticks;
            self.interval_ticks = initial_interval_ticks
                .max(RTO_MIN_TICKS)
                .min(PERSIST_MAX_TICKS);
        }
    }

    pub fn probe_due(&self, now_ticks: u64) -> bool {
        self.armed && now_ticks.saturating_sub(self.last_probe_ticks) >= self.interval_ticks
    }

    /// Record a probe and grow only the following interval.
    pub fn record_probe(&mut self, now_ticks: u64) {
        self.arm(now_ticks, PERSIST_INITIAL_TICKS);
        self.last_probe_ticks = now_ticks;
        self.interval_ticks = self.interval_ticks.saturating_mul(2).min(PERSIST_MAX_TICKS);
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

/// RFC 6298 retransmission timer and integer RTT estimator. Times are 100 Hz
/// monotonic timer-IRQ ticks; the estimator keeps eight fractional bits per tick.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetransmissionTimer {
    started_at_ticks: Option<u64>,
    rto_ticks: u64,
    srtt_scaled: u64,
    rttvar_scaled: u64,
    measured: bool,
}

impl RetransmissionTimer {
    pub const fn new() -> Self {
        Self {
            started_at_ticks: None,
            rto_ticks: RTO_INITIAL_TICKS,
            srtt_scaled: 0,
            rttvar_scaled: 0,
            measured: false,
        }
    }

    pub const fn is_armed(&self) -> bool {
        self.started_at_ticks.is_some()
    }

    pub const fn started_at_ticks(&self) -> Option<u64> {
        self.started_at_ticks
    }

    pub const fn rto_ticks(&self) -> u64 {
        self.rto_ticks
    }

    pub const fn srtt_ticks(&self) -> Option<u64> {
        if self.measured {
            Some(self.srtt_scaled / 8)
        } else {
            None
        }
    }

    pub const fn rttvar_ticks(&self) -> Option<u64> {
        if self.measured {
            Some(self.rttvar_scaled / 8)
        } else {
            None
        }
    }

    pub fn is_due(&self, now_ticks: u64) -> bool {
        self.started_at_ticks
            .is_some_and(|started_at| now_ticks >= started_at.saturating_add(self.rto_ticks))
    }

    pub fn start_if_stopped(&mut self, now_ticks: u64) {
        if self.started_at_ticks.is_none() {
            self.started_at_ticks = Some(now_ticks);
        }
    }

    pub fn restart(&mut self, now_ticks: u64) {
        self.started_at_ticks = Some(now_ticks);
    }

    pub fn stop(&mut self) {
        self.started_at_ticks = None;
    }

    /// ACK progress restarts the timer while any sequence space remains in flight.
    /// The advertised window does not cancel RTO for already-sent data.
    pub fn on_ack_progress(&mut self, now_ticks: u64, data_outstanding: bool) {
        if data_outstanding {
            self.restart(now_ticks);
        } else {
            self.stop();
        }
    }

    /// Record an unambiguous RTT sample and recompute RTO per RFC 6298 (2.2-2.4).
    pub fn sample(&mut self, sample_ticks: u64) {
        let sample = sample_ticks.clamp(1, RTO_MAX_TICKS);
        let sample_scaled = sample.saturating_mul(8);
        if self.measured {
            let difference = self.srtt_scaled.abs_diff(sample_scaled);
            self.rttvar_scaled = self
                .rttvar_scaled
                .saturating_mul(3)
                .saturating_add(difference)
                / 4;
            self.srtt_scaled = self
                .srtt_scaled
                .saturating_mul(7)
                .saturating_add(sample_scaled)
                / 8;
        } else {
            self.measured = true;
            self.srtt_scaled = sample_scaled;
            self.rttvar_scaled = sample.saturating_mul(4);
        }
        let margin_scaled = (self.rttvar_scaled.saturating_mul(4)).max(8);
        let estimate = self.srtt_scaled.saturating_add(margin_scaled).div_ceil(8);
        self.rto_ticks = estimate.clamp(RTO_MIN_TICKS, RTO_MAX_TICKS);
    }

    /// Double RTO after timeout, clamped to the RFC's permitted 60-second cap.
    pub fn on_timeout(&mut self, now_ticks: u64) {
        self.rto_ticks = self.rto_ticks.saturating_mul(2).min(RTO_MAX_TICKS);
        self.started_at_ticks = Some(now_ticks);
    }

    /// RFC 6298 (5.7): raise a sub-3-second SYN RTO to 3 seconds for data.
    pub fn reset_after_syn_timeout(&mut self) {
        let rto_ticks = self.rto_ticks.max(RTO_AFTER_SYN_TIMEOUT_TICKS);
        *self = Self {
            rto_ticks,
            ..Self::new()
        };
    }
}

/// Last accepted peer window update, tracked independently from ACK progress.
/// TCP sequence ordering uses the RFC serial-number half-range rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowUpdate {
    initialized: bool,
    sequence: u32,
    acknowledgement: u32,
}

impl WindowUpdate {
    pub const fn new() -> Self {
        Self {
            initialized: false,
            sequence: 0,
            acknowledgement: 0,
        }
    }

    pub fn accept(&mut self, sequence: u32, acknowledgement: u32) -> bool {
        let is_new = !self.initialized
            || serial_number_greater(sequence, self.sequence)
            || (sequence == self.sequence
                && serial_number_greater_or_equal(acknowledgement, self.acknowledgement));
        if is_new {
            self.initialized = true;
            self.sequence = sequence;
            self.acknowledgement = acknowledgement;
        }
        is_new
    }
}

fn serial_number_greater(left: u32, right: u32) -> bool {
    left != right && left.wrapping_sub(right) < SERIAL_HALF_RANGE
}

fn serial_number_greater_or_equal(left: u32, right: u32) -> bool {
    left == right || serial_number_greater(left, right)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutboundSegment {
    pub sequence: u32,
    pub flags: u8,
    pub payload: [u8; MSS_BYTES],
    pub length: usize,
    sent_at_ticks: u64,
    transmitted: bool,
    retransmitted: bool,
}

impl OutboundSegment {
    const fn empty() -> Self {
        Self {
            sequence: 0,
            flags: 0,
            payload: [0; MSS_BYTES],
            length: 0,
            sent_at_ticks: 0,
            transmitted: false,
            retransmitted: false,
        }
    }

    pub const fn sequence_length(&self) -> usize {
        self.length + (self.flags & SYN != 0) as usize + (self.flags & FIN != 0) as usize
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SendWindowError {
    Full,
    EmptySegment,
    PayloadTooLarge,
    InvalidAcknowledgement,
    InconsistentState,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SendAck {
    pub advanced: u32,
    pub acknowledged_flags: u8,
}

/// Fixed-capacity outstanding TCP data. Payload bytes stay kernel-owned until
/// their sequence space is cumulatively acknowledged; partial ACKs trim only
/// the acknowledged prefix so the remaining suffix can be retransmitted.
#[derive(Clone, Copy)]
pub struct SendWindow {
    segments: [Option<OutboundSegment>; SEND_WINDOW_SEGMENTS],
    length: usize,
    peak_segments: usize,
    peak_bytes: usize,
}

impl SendWindow {
    pub const fn new() -> Self {
        Self {
            segments: [None; SEND_WINDOW_SEGMENTS],
            length: 0,
            peak_segments: 0,
            peak_bytes: 0,
        }
    }

    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }

    pub const fn len(&self) -> usize {
        self.length
    }

    pub const fn available_slots(&self) -> usize {
        SEND_WINDOW_SEGMENTS - self.length
    }

    pub const fn peak_segments(&self) -> usize {
        self.peak_segments
    }

    pub const fn peak_bytes(&self) -> usize {
        self.peak_bytes
    }

    pub fn data_bytes_in_flight(&self) -> usize {
        self.segments[..self.length]
            .iter()
            .flatten()
            .map(|segment| segment.length)
            .sum()
    }

    /// Count acknowledged payload bytes, excluding SYN/FIN sequence space.
    pub fn acknowledged_data_bytes(
        &self,
        acknowledgement: u32,
        send_unacknowledged: u32,
        send_next: u32,
    ) -> Option<u32> {
        let mut remaining =
            Self::acknowledgement_advance(acknowledgement, send_unacknowledged, send_next)?
                as usize;
        let mut data_bytes = 0usize;
        for segment in self.segments[..self.length].iter().flatten() {
            if remaining == 0 {
                break;
            }
            let consumed = remaining.min(segment.sequence_length());
            let data_consumed = consumed
                .saturating_sub(usize::from(segment.flags & SYN != 0))
                .min(segment.length);
            data_bytes += data_consumed;
            remaining -= consumed;
        }
        (remaining == 0).then_some(data_bytes as u32)
    }

    pub fn segment(&self, index: usize) -> Option<OutboundSegment> {
        if index >= self.length {
            return None;
        }
        self.segments[index]
    }

    /// Record a successful send; probes are never RTT samples, and later sends
    /// of the same sequence are retransmissions under Karn's algorithm.
    pub fn mark_transmitted(
        &mut self,
        index: usize,
        now_ticks: u64,
        rtt_sample_eligible: bool,
    ) -> Result<(), SendWindowError> {
        let Some(mut segment) = self.segments.get(index).copied().flatten() else {
            return Err(SendWindowError::InconsistentState);
        };
        if segment.transmitted {
            segment.retransmitted = true;
        } else {
            segment.transmitted = true;
            segment.sent_at_ticks = now_ticks;
            segment.retransmitted = !rtt_sample_eligible;
        }
        self.segments[index] = Some(segment);
        Ok(())
    }

    /// Return one RFC 6298/Karn-safe RTT sample among segments fully covered by
    /// this cumulative ACK. Retransmitted segments are deliberately excluded.
    pub fn rtt_sample_ticks(
        &self,
        acknowledgement: u32,
        send_unacknowledged: u32,
        send_next: u32,
        now_ticks: u64,
    ) -> Option<u64> {
        let mut remaining =
            Self::acknowledgement_advance(acknowledgement, send_unacknowledged, send_next)?
                as usize;
        for segment in self.segments[..self.length].iter().flatten() {
            let sequence_length = segment.sequence_length();
            if remaining < sequence_length {
                break;
            }
            if segment.transmitted && !segment.retransmitted {
                return Some(now_ticks.saturating_sub(segment.sent_at_ticks).max(1));
            }
            remaining -= sequence_length;
        }
        None
    }

    pub fn last_flags(&self) -> Option<u8> {
        self.length
            .checked_sub(1)
            .and_then(|index| self.segments[index].map(|segment| segment.flags))
    }

    pub fn queue(
        &mut self,
        sequence: u32,
        flags: u8,
        payload: &[u8],
    ) -> Result<(), SendWindowError> {
        if payload.len() > MSS_BYTES {
            return Err(SendWindowError::PayloadTooLarge);
        }
        if payload.is_empty() && flags & (SYN | FIN) == 0 {
            return Err(SendWindowError::EmptySegment);
        }
        if self.length == SEND_WINDOW_SEGMENTS {
            return Err(SendWindowError::Full);
        }
        let mut segment = OutboundSegment::empty();
        segment.sequence = sequence;
        segment.flags = flags;
        segment.length = payload.len();
        segment.payload[..payload.len()].copy_from_slice(payload);
        self.segments[self.length] = Some(segment);
        self.length += 1;
        let outstanding_bytes = self.segments[..self.length]
            .iter()
            .flatten()
            .map(OutboundSegment::sequence_length)
            .sum();
        self.peak_segments = self.peak_segments.max(self.length);
        self.peak_bytes = self.peak_bytes.max(outstanding_bytes);
        Ok(())
    }

    /// Whether `acknowledgement` is a duplicate ACK or advances within the
    /// currently transmitted sequence range, using RFC serial-number ordering.
    pub fn acknowledgement_advance(
        acknowledgement: u32,
        send_unacknowledged: u32,
        send_next: u32,
    ) -> Option<u32> {
        let outstanding = send_next.wrapping_sub(send_unacknowledged);
        let advance = acknowledgement.wrapping_sub(send_unacknowledged);
        (outstanding < SERIAL_HALF_RANGE && advance <= outstanding).then_some(advance)
    }

    /// Drop fully acknowledged segments and trim a partially acknowledged data
    /// segment. The caller updates `send_unacknowledged` to the accepted ACK.
    pub fn acknowledge(
        &mut self,
        acknowledgement: u32,
        send_unacknowledged: u32,
        send_next: u32,
    ) -> Result<SendAck, SendWindowError> {
        let advance =
            Self::acknowledgement_advance(acknowledgement, send_unacknowledged, send_next)
                .ok_or(SendWindowError::InvalidAcknowledgement)?;
        if advance == 0 {
            return Ok(SendAck::default());
        }

        let mut remaining = advance as usize;
        let mut acknowledged_flags = 0u8;
        while remaining != 0 {
            let Some(mut segment) = self.segments[0] else {
                return Err(SendWindowError::InconsistentState);
            };
            let sequence_length = segment.sequence_length();
            if remaining >= sequence_length {
                remaining -= sequence_length;
                acknowledged_flags |= segment.flags;
                self.remove_first();
                continue;
            }

            let syn_bytes = usize::from(segment.flags & SYN != 0);
            if remaining < syn_bytes {
                return Err(SendWindowError::InconsistentState);
            }
            let data_bytes = remaining - syn_bytes;
            if data_bytes > segment.length {
                return Err(SendWindowError::InconsistentState);
            }
            if syn_bytes != 0 {
                segment.flags &= !SYN;
                acknowledged_flags |= SYN;
            }
            if data_bytes != 0 {
                segment.payload.copy_within(data_bytes..segment.length, 0);
                segment.length -= data_bytes;
            }
            segment.sequence = acknowledgement;
            self.segments[0] = Some(segment);
            remaining = 0;
        }
        Ok(SendAck {
            advanced: advance,
            acknowledged_flags,
        })
    }

    pub fn clear(&mut self) {
        *self = Self::new();
    }

    fn remove_first(&mut self) {
        for index in 1..self.length {
            self.segments[index - 1] = self.segments[index];
        }
        self.length -= 1;
        self.segments[self.length] = None;
    }
}

/// Reno/NewReno congestion state. The congestion window follows the peer's
/// advertised window, while the fixed SendWindow remains an independent memory
/// bound. Congestion-avoidance increments use Q32 fractional credit so growth
/// does not stall when SMSS*SMSS/cwnd is below one byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CongestionControl {
    congestion_window: usize,
    slow_start_threshold: usize,
    congestion_avoidance_credit: u64,
}

impl CongestionControl {
    pub const fn new() -> Self {
        Self {
            congestion_window: INITIAL_CONGESTION_WINDOW_BYTES,
            slow_start_threshold: MAX_CONGESTION_WINDOW_BYTES,
            congestion_avoidance_credit: 0,
        }
    }

    pub const fn congestion_window(&self) -> usize {
        self.congestion_window
    }

    pub const fn slow_start_threshold(&self) -> usize {
        self.slow_start_threshold
    }

    pub const fn in_slow_start(&self) -> bool {
        self.congestion_window < self.slow_start_threshold
    }

    pub const fn available_bytes(&self, flight_size: usize) -> usize {
        self.congestion_window.saturating_sub(flight_size)
    }

    /// Apply RFC 5681 growth for an ACK that advances over payload data.
    pub fn acknowledge_new_data(&mut self, acknowledged_data_bytes: u32) -> bool {
        if acknowledged_data_bytes == 0 || self.congestion_window >= MAX_CONGESTION_WINDOW_BYTES {
            self.congestion_avoidance_credit = 0;
            return false;
        }
        let previous = self.congestion_window;
        if self.in_slow_start() {
            self.congestion_window = self
                .congestion_window
                .saturating_add((acknowledged_data_bytes as usize).min(MSS_BYTES))
                .min(MAX_CONGESTION_WINDOW_BYTES);
            self.congestion_avoidance_credit = 0;
        } else {
            let numerator = ((MSS_BYTES * MSS_BYTES) as u64) << 32;
            let increment = numerator / self.congestion_window as u64;
            let credit = self.congestion_avoidance_credit.saturating_add(increment);
            let whole_bytes = (credit >> 32) as usize;
            self.congestion_avoidance_credit = credit & 0xffff_ffff;
            self.congestion_window = self
                .congestion_window
                .saturating_add(whole_bytes)
                .min(MAX_CONGESTION_WINDOW_BYTES);
        }
        self.congestion_window != previous
    }

    /// Enter RFC 5681 fast recovery after the third duplicate ACK.
    pub fn enter_fast_recovery(&mut self, flight_size: usize) {
        self.slow_start_threshold = (flight_size / 2)
            .max(2 * MSS_BYTES)
            .min(MAX_CONGESTION_WINDOW_BYTES);
        self.congestion_window = self
            .slow_start_threshold
            .saturating_add(3 * MSS_BYTES)
            .min(MAX_CONGESTION_WINDOW_BYTES);
        self.congestion_avoidance_credit = 0;
    }

    /// Inflate cwnd by one SMSS for each additional duplicate ACK.
    pub fn acknowledge_duplicate_in_recovery(&mut self) {
        self.congestion_window = self
            .congestion_window
            .saturating_add(MSS_BYTES)
            .min(MAX_CONGESTION_WINDOW_BYTES);
    }

    /// NewReno partial-ACK deflation, including one SMSS after at least one
    /// complete SMSS has left the network.
    pub fn acknowledge_partial_recovery(&mut self, acknowledged_data_bytes: u32) {
        let acknowledged = acknowledged_data_bytes as usize;
        self.congestion_window = self
            .congestion_window
            .saturating_sub(acknowledged)
            .saturating_add(if acknowledged >= MSS_BYTES {
                MSS_BYTES
            } else {
                0
            })
            .min(MAX_CONGESTION_WINDOW_BYTES);
        self.congestion_avoidance_credit = 0;
    }

    /// NewReno's flight-aware full-recovery deflation avoids a post-recovery burst.
    pub fn complete_recovery(&mut self, flight_size: usize) {
        self.congestion_window = self
            .slow_start_threshold
            .min(flight_size.max(MSS_BYTES).saturating_add(MSS_BYTES));
        self.congestion_avoidance_credit = 0;
    }

    /// RFC 5681 timeout response: compute ssthresh from FlightSize and restart
    /// with a one-SMSS loss window. Retransmission itself remains a separate path.
    pub fn retransmission_timeout(&mut self, flight_size: usize) {
        self.slow_start_threshold = (flight_size / 2)
            .max(2 * MSS_BYTES)
            .min(MAX_CONGESTION_WINDOW_BYTES);
        self.congestion_window = MSS_BYTES;
        self.congestion_avoidance_credit = 0;
    }
}

pub const FAST_RETRANSMIT_DUP_ACK_THRESHOLD: u8 = 3;

/// Per-connection bookkeeping for bounded fast recovery through one saved send edge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FastRetransmit {
    previous_acknowledgement: Option<u32>,
    previous_window: u16,
    duplicate_ack_count: u8,
    triggered: bool,
    recovery_point: Option<u32>,
    timeout_recovery_point: Option<u32>,
}

impl FastRetransmit {
    pub const fn new() -> Self {
        Self {
            previous_acknowledgement: None,
            previous_window: 0,
            duplicate_ack_count: 0,
            triggered: false,
            recovery_point: None,
            timeout_recovery_point: None,
        }
    }

    /// Establish a new ACK/window baseline and leave any prior recovery episode.
    pub fn reset_baseline(&mut self, acknowledgement: u32, advertised_window: u16) {
        self.previous_acknowledgement = Some(acknowledgement);
        self.previous_window = advertised_window;
        self.duplicate_ack_count = 0;
        self.triggered = false;
        self.recovery_point = None;
        self.timeout_recovery_point = None;
    }

    /// Leave fast recovery after RTO while suppressing duplicate-ACK recovery
    /// until an ACK covers data sent beyond the saved timeout edge.
    pub fn record_timeout(
        &mut self,
        acknowledgement: u32,
        advertised_window: u16,
        recovery_point: u32,
    ) {
        self.previous_acknowledgement = Some(acknowledgement);
        self.previous_window = advertised_window;
        self.duplicate_ack_count = 0;
        self.triggered = false;
        self.recovery_point = None;
        self.timeout_recovery_point = Some(recovery_point);
    }

    pub fn is_duplicate_ack_in_recovery(
        &self,
        acknowledgement: u32,
        send_unacknowledged: u32,
        send_next: u32,
        flags: u8,
        payload_length: usize,
        advertised_window: u16,
        oldest_segment_has_data: bool,
    ) -> bool {
        self.in_recovery()
            && acknowledgement == send_unacknowledged
            && send_next != send_unacknowledged
            && flags == ACK
            && payload_length == 0
            && advertised_window != 0
            && oldest_segment_has_data
            && self.previous_acknowledgement == Some(acknowledgement)
            && self.previous_window == advertised_window
    }

    pub const fn duplicate_ack_count(&self) -> u8 {
        self.duplicate_ack_count
    }

    pub const fn triggered(&self) -> bool {
        self.triggered
    }

    pub const fn in_recovery(&self) -> bool {
        self.recovery_point.is_some()
    }

    pub const fn recovery_point(&self) -> Option<u32> {
        self.recovery_point
    }

    /// Count only valid, pure duplicate ACKs for outstanding data with an
    /// unchanged advertised window. A partial ACK in recovery requests an
    /// immediate retransmission of the newly exposed oldest data segment.
    pub fn observe_ack(
        &mut self,
        acknowledgement: u32,
        send_unacknowledged: u32,
        send_next: u32,
        flags: u8,
        payload_length: usize,
        advertised_window: u16,
        oldest_segment_has_data: bool,
    ) -> bool {
        let Some(advance) =
            SendWindow::acknowledgement_advance(acknowledgement, send_unacknowledged, send_next)
        else {
            return false;
        };

        if let Some(timeout_recovery_point) = self.timeout_recovery_point {
            let covers_new_data = acknowledgement != timeout_recovery_point
                && acknowledgement.wrapping_sub(timeout_recovery_point) < SERIAL_HALF_RANGE;
            if covers_new_data {
                self.reset_baseline(acknowledgement, advertised_window);
            } else {
                self.previous_acknowledgement = Some(acknowledgement);
                self.previous_window = advertised_window;
                self.duplicate_ack_count = 0;
                self.triggered = false;
                return false;
            }
        }

        if let Some(recovery_point) = self.recovery_point {
            if advance == 0 {
                return false;
            }
            if acknowledgement.wrapping_sub(recovery_point) < SERIAL_HALF_RANGE {
                self.reset_baseline(acknowledgement, advertised_window);
                return false;
            }

            self.previous_acknowledgement = Some(acknowledgement);
            self.previous_window = advertised_window;
            self.duplicate_ack_count = 0;
            return oldest_segment_has_data;
        }

        let eligible_duplicate = acknowledgement == send_unacknowledged
            && send_next != send_unacknowledged
            && flags == ACK
            && payload_length == 0
            && advertised_window != 0
            && oldest_segment_has_data;
        if !eligible_duplicate {
            self.reset_baseline(acknowledgement, advertised_window);
            return false;
        }

        if self.previous_acknowledgement != Some(acknowledgement)
            || self.previous_window != advertised_window
        {
            self.reset_baseline(acknowledgement, advertised_window);
            return false;
        }
        if self.triggered {
            return false;
        }

        self.duplicate_ack_count = self.duplicate_ack_count.saturating_add(1);
        if self.duplicate_ack_count >= FAST_RETRANSMIT_DUP_ACK_THRESHOLD {
            self.triggered = true;
            self.recovery_point = Some(send_next);
            return true;
        }
        false
    }
}

const REASSEMBLY_WORDS: usize = MAX_STREAM_BYTES.div_ceil(64);

/// Fixed-capacity receive state; payload bytes live in the caller's application buffer.
#[derive(Clone, Copy)]
pub struct ReceiveReassembly {
    initialized: bool,
    origin: u32,
    occupied: [u64; REASSEMBLY_WORDS],
    pending_fin_offset: Option<u16>,
    pending_push_offset: Option<u16>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReassemblyError {
    NotInitialized,
    InvalidCapacity,
    InvalidSequence,
    StateMismatch,
    AlreadyFinished,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReassemblyOutcome {
    pub inserted_bytes: usize,
    pub duplicate_bytes: usize,
    pub conflicting_bytes: usize,
    pub trimmed_bytes: usize,
    pub discarded_after_fin_bytes: usize,
    pub advanced_bytes: usize,
    pub buffered_out_of_order: bool,
    pub fin_queued: bool,
    pub fin_conflict: bool,
    pub fin_consumed: bool,
    pub push_deferred: bool,
    pub push_ready: bool,
}

impl ReceiveReassembly {
    pub const fn new() -> Self {
        Self {
            initialized: false,
            origin: 0,
            occupied: [0; REASSEMBLY_WORDS],
            pending_fin_offset: None,
            pending_push_offset: None,
        }
    }

    /// Start a new receive stream at the post-handshake sequence edge.
    pub fn begin(&mut self, origin: u32) {
        self.initialized = true;
        self.origin = origin;
        self.occupied.fill(0);
        self.pending_fin_offset = None;
        self.pending_push_offset = None;
    }

    /// Clear all buffered ranges and control markers before a connection slot is reused.
    pub fn clear(&mut self) {
        *self = Self::new();
    }

    /// Count every occupied byte, including segments buffered beyond a gap.
    pub fn buffered_bytes(&self, capacity: usize) -> usize {
        (0..capacity)
            .filter(|offset| self.occupied[offset / 64] & (1u64 << (offset % 64)) != 0)
            .count()
    }

    /// Release an application-consumed prefix and rebase all buffered sequence ranges.
    /// The TCP receive edge is unchanged; only the bounded storage origin moves forward.
    pub fn consume_prefix(
        &mut self,
        consumed: usize,
        output: &mut [u8],
        capacity: usize,
        receive_next: &mut u32,
        received_length: &mut usize,
        peer_fin: bool,
    ) -> Result<(), ReassemblyError> {
        if !self.initialized {
            return Err(ReassemblyError::NotInitialized);
        }
        if capacity > MAX_STREAM_BYTES || capacity > output.len() {
            return Err(ReassemblyError::InvalidCapacity);
        }
        if *received_length > capacity
            || consumed > *received_length
            || *receive_next
                != self
                    .origin
                    .wrapping_add(*received_length as u32)
                    .wrapping_add(u32::from(peer_fin))
        {
            return Err(ReassemblyError::StateMismatch);
        }
        if self
            .pending_fin_offset
            .is_some_and(|offset| (offset as usize) < consumed)
            || self
                .pending_push_offset
                .is_some_and(|offset| (offset as usize) < consumed)
        {
            return Err(ReassemblyError::StateMismatch);
        }

        let old_occupied = self.occupied;
        self.occupied.fill(0);
        for destination in 0..capacity.saturating_sub(consumed) {
            let source = destination + consumed;
            if old_occupied[source / 64] & (1u64 << (source % 64)) != 0 {
                self.occupied[destination / 64] |= 1u64 << (destination % 64);
            }
        }
        output.copy_within(consumed..capacity, 0);
        output[capacity - consumed..capacity].fill(0);
        self.pending_fin_offset = self
            .pending_fin_offset
            .map(|offset| offset - consumed as u16);
        self.pending_push_offset = self
            .pending_push_offset
            .map(|offset| offset - consumed as u16);
        self.origin = self.origin.wrapping_add(consumed as u32);
        *received_length -= consumed;
        Ok(())
    }

    /// Insert newly received bytes, preserving the first copy of overlapping data.
    /// `receive_next` advances only across a complete contiguous prefix; FIN is consumed
    /// only once all bytes before it have arrived, and PSH becomes ready at its boundary.
    pub fn process(
        &mut self,
        sequence: u32,
        payload: &[u8],
        flags: u8,
        output: &mut [u8],
        capacity: usize,
        receive_next: &mut u32,
        received_length: &mut usize,
        peer_fin: &mut bool,
        message_ready: &mut bool,
    ) -> Result<ReassemblyOutcome, ReassemblyError> {
        if !self.initialized {
            return Err(ReassemblyError::NotInitialized);
        }
        if capacity > MAX_STREAM_BYTES || capacity > output.len() {
            return Err(ReassemblyError::InvalidCapacity);
        }
        if *peer_fin {
            return Err(ReassemblyError::AlreadyFinished);
        }
        if *received_length > capacity
            || *receive_next != self.origin.wrapping_add(*received_length as u32)
        {
            return Err(ReassemblyError::StateMismatch);
        }

        let relative_start = sequence.wrapping_sub(self.origin);
        if relative_start == SERIAL_HALF_RANGE {
            return Err(ReassemblyError::InvalidSequence);
        }
        let (start_offset, payload_skip) = if relative_start < SERIAL_HALF_RANGE {
            (relative_start as usize, 0usize)
        } else {
            let before_origin = self.origin.wrapping_sub(sequence) as usize;
            if before_origin >= payload.len() {
                (0, payload.len())
            } else {
                (0, before_origin)
            }
        };
        let end_sequence = sequence.wrapping_add(payload.len() as u32);
        let relative_end = end_sequence.wrapping_sub(self.origin);
        let end_offset = (relative_end < SERIAL_HALF_RANGE).then_some(relative_end as usize);
        let initial_length = *received_length;
        let mut outcome = ReassemblyOutcome::default();

        if payload_skip != 0 {
            outcome.trimmed_bytes = payload_skip;
        }
        for (payload_index, byte) in payload.iter().enumerate().skip(payload_skip) {
            let offset = start_offset + payload_index - payload_skip;
            if offset >= capacity {
                outcome.trimmed_bytes += 1;
                continue;
            }
            if self
                .pending_fin_offset
                .is_some_and(|fin_offset| offset >= fin_offset as usize)
            {
                outcome.discarded_after_fin_bytes += 1;
                continue;
            }
            let word = offset / 64;
            let mask = 1u64 << (offset % 64);
            if self.occupied[word] & mask != 0 {
                if output[offset] == *byte {
                    outcome.duplicate_bytes += 1;
                } else {
                    // First arrival wins for conflicting overlap; never rewrite queued bytes.
                    outcome.conflicting_bytes += 1;
                }
            } else {
                output[offset] = *byte;
                self.occupied[word] |= mask;
                outcome.inserted_bytes += 1;
                if offset > initial_length {
                    outcome.buffered_out_of_order = true;
                }
            }
        }

        if flags & PSH != 0 {
            if let Some(offset) = end_offset.filter(|offset| *offset <= capacity) {
                let offset = offset as u16;
                if self
                    .pending_push_offset
                    .is_none_or(|current| offset < current)
                {
                    self.pending_push_offset = Some(offset);
                }
                outcome.push_deferred = offset as usize > *received_length;
            }
        }

        if flags & FIN != 0 {
            if let Some(offset) = end_offset.filter(|offset| *offset <= capacity) {
                if offset < *received_length {
                    outcome.fin_conflict = true;
                } else if let Some(current) = self.pending_fin_offset {
                    if current as usize != offset {
                        outcome.fin_conflict = true;
                    }
                } else {
                    // Data queued beyond a newly observed FIN is not part of the stream.
                    for queued in offset..capacity {
                        let word = queued / 64;
                        let mask = 1u64 << (queued % 64);
                        if self.occupied[word] & mask != 0 {
                            self.occupied[word] &= !mask;
                            output[queued] = 0;
                            outcome.discarded_after_fin_bytes += 1;
                        }
                    }
                    if self
                        .pending_push_offset
                        .is_some_and(|push_offset| push_offset as usize > offset)
                    {
                        self.pending_push_offset = None;
                    }
                    self.pending_fin_offset = Some(offset as u16);
                    outcome.fin_queued = true;
                }
            } else {
                outcome.fin_conflict = true;
            }
        }

        while *received_length < capacity {
            let offset = *received_length;
            if self.occupied[offset / 64] & (1u64 << (offset % 64)) == 0 {
                break;
            }
            *received_length += 1;
        }
        outcome.advanced_bytes = *received_length - initial_length;
        *receive_next = self.origin.wrapping_add(*received_length as u32);

        if self
            .pending_push_offset
            .is_some_and(|offset| offset as usize <= *received_length)
        {
            self.pending_push_offset = None;
            *message_ready = true;
            outcome.push_ready = true;
        }
        if self.pending_fin_offset == Some(*received_length as u16) {
            self.pending_fin_offset = None;
            *peer_fin = true;
            *message_ready = true;
            *receive_next = receive_next.wrapping_add(1);
            outcome.fin_consumed = true;
        }

        Ok(outcome)
    }
}

/// Compute the advertised fixed receive window from contiguous application bytes.
pub fn advertised_receive_window(capacity: usize, received_length: usize) -> u16 {
    capacity
        .saturating_sub(received_length)
        .min(u16::MAX as usize) as u16
}

/// RFC 9293 receive-window acceptability test using modulo-2^32 sequence arithmetic.
pub fn sequence_segment_in_receive_window(
    sequence: u32,
    sequence_length: usize,
    receive_next: u32,
    receive_window: u16,
) -> bool {
    if sequence_length >= SERIAL_HALF_RANGE as usize {
        return false;
    }
    if sequence_length == 0 {
        return if receive_window == 0 {
            sequence == receive_next
        } else {
            sequence.wrapping_sub(receive_next) < receive_window as u32
        };
    }
    if receive_window == 0 {
        return false;
    }
    let first = sequence.wrapping_sub(receive_next);
    let last = sequence
        .wrapping_add(sequence_length as u32 - 1)
        .wrapping_sub(receive_next);
    first < receive_window as u32 || last < receive_window as u32
}

/// Validate a complete TCP segment, including the IPv4 pseudo-header checksum.
/// Header options are accepted and skipped after their declared bounds are checked.
pub fn parse_segment(
    source: [u8; 4],
    destination: [u8; 4],
    bytes: &[u8],
) -> Result<Segment<'_>, Error> {
    if bytes.len() < HEADER_BYTES {
        return Err(Error::Truncated);
    }
    let header_length = ((bytes[12] >> 4) as usize) * 4;
    if header_length < HEADER_BYTES || header_length > 60 || header_length > bytes.len() {
        return Err(Error::InvalidHeaderLength);
    }
    if bytes.len() > u16::MAX as usize {
        return Err(Error::InvalidLength);
    }
    if tcp_checksum(source, destination, bytes) != 0 {
        return Err(Error::InvalidChecksum);
    }
    Ok(Segment {
        source_port: u16::from_be_bytes([bytes[0], bytes[1]]),
        destination_port: u16::from_be_bytes([bytes[2], bytes[3]]),
        sequence: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        acknowledgement: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        flags: bytes[13],
        window: u16::from_be_bytes([bytes[14], bytes[15]]),
        payload: &bytes[header_length..],
    })
}

/// Return the sequence, acknowledgement, and flags for a reset to a received segment.
/// A received RST is deliberately ignored to prevent reset loops.
pub fn reset_response_fields(received: Segment<'_>) -> Option<(u32, u32, u8)> {
    if received.flags & RST != 0 {
        return None;
    }
    if received.flags & ACK != 0 {
        Some((received.acknowledgement, 0, RST))
    } else {
        let consumed = received.payload.len() as u32
            + u32::from(received.flags & SYN != 0)
            + u32::from(received.flags & FIN != 0);
        Some((0, received.sequence.wrapping_add(consumed), RST | ACK))
    }
}

/// Build one option-free TCP segment and fill its IPv4 pseudo-header checksum.
pub fn build_segment(
    source: [u8; 4],
    destination: [u8; 4],
    source_port: u16,
    destination_port: u16,
    sequence: u32,
    acknowledgement: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
    output: &mut [u8],
) -> Result<usize, Error> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(Error::PayloadTooLarge);
    }
    let length = HEADER_BYTES + payload.len();
    if output.len() < length {
        return Err(Error::OutputBufferTooSmall);
    }
    output[..length].fill(0);
    output[0..2].copy_from_slice(&source_port.to_be_bytes());
    output[2..4].copy_from_slice(&destination_port.to_be_bytes());
    output[4..8].copy_from_slice(&sequence.to_be_bytes());
    output[8..12].copy_from_slice(&acknowledgement.to_be_bytes());
    output[12] = 5 << 4;
    output[13] = flags;
    output[14..16].copy_from_slice(&window.to_be_bytes());
    output[HEADER_BYTES..length].copy_from_slice(payload);
    let checksum = tcp_checksum(source, destination, &output[..length]);
    output[16..18].copy_from_slice(&checksum.to_be_bytes());
    Ok(length)
}

/// Compute the one's-complement checksum over the IPv4 pseudo-header and segment.
pub fn tcp_checksum(source: [u8; 4], destination: [u8; 4], segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in source.chunks_exact(2).chain(destination.chunks_exact(2)) {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    sum += 6;
    sum += segment.len() as u32;
    let mut chunks = segment.chunks_exact(2);
    for pair in &mut chunks {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    if let Some(last) = chunks.remainder().first() {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: [u8; 4] = [192, 0, 2, 1];
    const SERVER: [u8; 4] = [192, 0, 2, 2];

    #[test]
    fn retransmission_timer_uses_deadlines_exponential_backoff_and_caps() {
        let mut timer = RetransmissionTimer::new();
        let initial = RTO_INITIAL_TICKS;
        assert_eq!(timer.rto_ticks(), RTO_INITIAL_TICKS);
        assert!(!timer.is_armed());
        timer.start_if_stopped(10);
        assert_eq!(timer.started_at_ticks(), Some(10));
        assert!(!timer.is_due(10 + initial - 1));
        assert!(timer.is_due(10 + initial));
        timer.on_timeout(10 + initial);
        assert_eq!(timer.rto_ticks(), initial * 2);
        assert!(!timer.is_due(10 + initial * 3 - 1));
        assert!(timer.is_due(10 + initial * 3));
        timer.on_timeout(10 + initial * 3);
        assert_eq!(timer.rto_ticks(), initial * 4);
        let mut now = 10 + initial * 3;
        for _ in 0..8 {
            now = now.saturating_add(timer.rto_ticks());
            timer.on_timeout(now);
        }
        assert_eq!(timer.rto_ticks(), RTO_MAX_TICKS);
        assert!(timer.is_due(u64::MAX));
        timer.restart(20_000);
        assert_eq!(timer.started_at_ticks(), Some(20_000));
        assert!(!timer.is_due(25_999));
        assert!(timer.is_due(26_000));
        timer.stop();
        assert!(!timer.is_armed());
        assert_eq!(timer.started_at_ticks(), None);
        assert!(!timer.is_due(u64::MAX));
    }

    #[test]
    fn ack_progress_keeps_rto_armed_for_outstanding_data() {
        let mut timer = RetransmissionTimer::new();
        let initial = RTO_INITIAL_TICKS;
        timer.start_if_stopped(10);
        timer.on_ack_progress(50, true);
        assert_eq!(timer.started_at_ticks(), Some(50));
        assert!(!timer.is_due(50 + initial - 1));
        assert!(timer.is_due(50 + initial));

        timer.on_ack_progress(151, false);
        assert!(!timer.is_armed());
        assert!(!timer.is_due(u64::MAX));
    }

    #[test]
    fn retransmission_timer_estimates_rtt_and_applies_syn_timeout_reset() {
        let mut timer = RetransmissionTimer::new();
        timer.sample(40);
        assert_eq!(timer.srtt_ticks(), Some(40));
        assert_eq!(timer.rttvar_ticks(), Some(20));
        assert_eq!(timer.rto_ticks(), 120);
        timer.sample(80);
        assert_eq!(timer.srtt_ticks(), Some(45));
        assert_eq!(timer.rttvar_ticks(), Some(25));
        assert_eq!(timer.rto_ticks(), 145);
        timer.sample(0);
        assert_eq!(timer.rto_ticks(), 159);
        timer.sample(RTO_MAX_TICKS);
        assert_eq!(timer.rto_ticks(), RTO_MAX_TICKS);

        timer.start_if_stopped(100);
        timer.reset_after_syn_timeout();
        assert!(!timer.is_armed());
        assert_eq!(timer.rto_ticks(), RTO_MAX_TICKS);
        assert_eq!(timer.srtt_ticks(), None);
    }

    #[test]
    fn syn_timeout_reset_raises_one_retry_but_preserves_two_retry_backoff() {
        let mut one_timeout = RetransmissionTimer::new();
        one_timeout.sample(1);
        one_timeout.on_timeout(100);
        assert_eq!(one_timeout.rto_ticks(), 200);
        one_timeout.reset_after_syn_timeout();
        assert_eq!(one_timeout.rto_ticks(), RTO_AFTER_SYN_TIMEOUT_TICKS);

        let mut two_timeouts = RetransmissionTimer::new();
        two_timeouts.sample(1);
        two_timeouts.on_timeout(100);
        two_timeouts.on_timeout(300);
        assert_eq!(two_timeouts.rto_ticks(), 400);
        two_timeouts.reset_after_syn_timeout();
        assert_eq!(two_timeouts.rto_ticks(), 400);
    }

    #[test]
    fn retransmission_timer_arms_for_fin_at_zero_window_but_not_probe_data() {
        assert!(should_arm_retransmission_timer(SYN, 0));
        assert!(should_arm_retransmission_timer(FIN | ACK, 0));
        assert!(should_arm_retransmission_timer(ACK, 1));
        assert!(!should_arm_retransmission_timer(ACK | PSH, 0));
    }

    #[test]
    fn send_window_rtt_samples_obey_karn_and_require_fully_acked_segments() {
        let mut window = SendWindow::new();
        window.queue(100, ACK, b"first").unwrap();
        window.queue(105, ACK | PSH, b"second").unwrap();
        window.mark_transmitted(0, 10, true).unwrap();
        window.mark_transmitted(1, 20, true).unwrap();
        assert_eq!(window.rtt_sample_ticks(104, 100, 111, 50), None);
        assert_eq!(window.rtt_sample_ticks(105, 100, 111, 50), Some(40));

        window.mark_transmitted(0, 60, true).unwrap();
        assert_eq!(window.rtt_sample_ticks(111, 100, 111, 50), Some(30));
        window.mark_transmitted(1, 60, true).unwrap();
        assert_eq!(window.rtt_sample_ticks(111, 100, 111, 70), None);
    }

    #[test]
    fn persist_probe_transmission_is_not_an_rtt_sample_candidate() {
        let mut window = SendWindow::new();
        window.queue(200, ACK | PSH, b"probe").unwrap();
        window.mark_transmitted(0, 20, false).unwrap();
        assert_eq!(window.rtt_sample_ticks(205, 200, 205, 70), None);
    }

    #[test]
    fn congestion_control_uses_iw10_slow_start_and_fractional_avoidance() {
        let mut congestion = CongestionControl::new();
        assert_eq!(congestion.congestion_window(), 640);
        assert_eq!(
            congestion.slow_start_threshold(),
            MAX_CONGESTION_WINDOW_BYTES
        );
        assert_eq!(congestion.available_bytes(600), 40);
        assert_eq!(congestion.available_bytes(641), 0);
        assert!(congestion.in_slow_start());
        assert!(congestion.acknowledge_new_data(32));
        assert_eq!(congestion.congestion_window(), 672);
        assert!(!congestion.acknowledge_new_data(0));

        congestion.congestion_window = 8192;
        congestion.slow_start_threshold = 4096;
        assert!(!congestion.in_slow_start());
        assert!(!congestion.acknowledge_new_data(MSS_BYTES as u32));
        assert!(congestion.acknowledge_new_data(MSS_BYTES as u32));
        assert_eq!(congestion.congestion_window(), 8193);

        congestion.congestion_window = MAX_CONGESTION_WINDOW_BYTES - 4;
        congestion.slow_start_threshold = MAX_CONGESTION_WINDOW_BYTES;
        assert!(congestion.acknowledge_new_data(MSS_BYTES as u32));
        assert_eq!(congestion.congestion_window(), MAX_CONGESTION_WINDOW_BYTES);
    }

    #[test]
    fn congestion_control_halves_on_fast_recovery_and_deflates_partial_acks() {
        let mut congestion = CongestionControl::new();
        congestion.enter_fast_recovery(512);
        assert_eq!(congestion.slow_start_threshold(), 256);
        assert_eq!(congestion.congestion_window(), 448);

        congestion.acknowledge_duplicate_in_recovery();
        assert_eq!(congestion.congestion_window(), 512);
        congestion.acknowledge_partial_recovery(64);
        assert_eq!(congestion.congestion_window(), 512);
        congestion.acknowledge_partial_recovery(32);
        assert_eq!(congestion.congestion_window(), 480);
        congestion.acknowledge_partial_recovery(128);
        assert_eq!(congestion.congestion_window(), 416);
        congestion.complete_recovery(0);
        assert_eq!(congestion.congestion_window(), 128);
    }

    #[test]
    fn congestion_control_timeout_uses_flight_size_and_one_mss_loss_window() {
        let mut congestion = CongestionControl::new();
        congestion.retransmission_timeout(640);
        assert_eq!(congestion.slow_start_threshold(), 320);
        assert_eq!(congestion.congestion_window(), MSS_BYTES);
        assert!(congestion.acknowledge_new_data(MSS_BYTES as u32));
        assert_eq!(congestion.congestion_window(), 2 * MSS_BYTES);

        congestion.retransmission_timeout(1);
        assert_eq!(congestion.slow_start_threshold(), 2 * MSS_BYTES);
        assert_eq!(congestion.congestion_window(), MSS_BYTES);
    }

    #[test]
    fn send_window_is_fixed_capacity_and_cumulative_ack_frees_slots() {
        let mut window = SendWindow::new();
        let payload = [0x5a; MSS_BYTES];
        let mut next = 0x1000u32;
        for _ in 0..SEND_WINDOW_SEGMENTS {
            window.queue(next, ACK, &payload).unwrap();
            next = next.wrapping_add(MSS_BYTES as u32);
        }
        assert_eq!(window.len(), SEND_WINDOW_SEGMENTS);
        assert_eq!(window.available_slots(), 0);
        assert_eq!(window.peak_segments(), SEND_WINDOW_SEGMENTS);
        assert_eq!(window.peak_bytes(), SEND_WINDOW_BYTES);
        assert_eq!(
            window.queue(next, ACK, &payload),
            Err(SendWindowError::Full)
        );

        let acknowledged = window.acknowledge(0x1040, 0x1000, next).unwrap();
        assert_eq!(acknowledged.advanced, MSS_BYTES as u32);
        assert_eq!(window.len(), SEND_WINDOW_SEGMENTS - 1);
        window.queue(next, ACK, &payload).unwrap();
        assert_eq!(window.len(), SEND_WINDOW_SEGMENTS);
        assert_eq!(window.last_flags(), Some(ACK));
        window.clear();
        assert!(window.is_empty());
        assert_eq!(window.peak_segments(), 0);
        assert_eq!(window.peak_bytes(), 0);
    }

    #[test]
    fn send_window_partial_ack_trims_only_the_unacknowledged_suffix() {
        let mut window = SendWindow::new();
        window.queue(100, ACK | PSH, b"abcdef").unwrap();

        let acknowledged = window.acknowledge(103, 100, 106).unwrap();
        assert_eq!(acknowledged.advanced, 3);
        assert_eq!(window.len(), 1);
        let remaining = window.segment(0).unwrap();
        assert_eq!(remaining.sequence, 103);
        assert_eq!(remaining.flags, ACK | PSH);
        assert_eq!(remaining.length, 3);
        assert_eq!(&remaining.payload[..remaining.length], b"def");
    }

    #[test]
    fn send_window_cumulative_ack_crosses_segments_and_wraps_sequence_space() {
        let mut window = SendWindow::new();
        let full = [0x31; MSS_BYTES];
        window.queue(0xffff_ffe0, ACK, &full).unwrap();
        window.queue(0x20, ACK | PSH, &[0x42; 32]).unwrap();

        let acknowledged = window.acknowledge(0x30, 0xffff_ffe0, 0x40).unwrap();
        assert_eq!(acknowledged.advanced, 0x50);
        assert_eq!(window.len(), 1);
        let remaining = window.segment(0).unwrap();
        assert_eq!(remaining.sequence, 0x30);
        assert_eq!(remaining.length, 16);
        assert_eq!(&remaining.payload[..remaining.length], &[0x42; 16]);
        assert_eq!(remaining.flags, ACK | PSH);
        assert_eq!(
            SendWindow::acknowledgement_advance(0xffff_ffff, 0x30, 0x40),
            None
        );
    }

    #[test]
    fn send_window_rejects_future_and_stale_acknowledgements_without_mutation() {
        let mut window = SendWindow::new();
        window.queue(0x100, ACK, &[1, 2, 3, 4]).unwrap();
        let before = window.segment(0).unwrap();

        assert_eq!(
            window.acknowledge(0x105, 0x100, 0x104),
            Err(SendWindowError::InvalidAcknowledgement)
        );
        assert_eq!(
            window.acknowledge(0x0ff, 0x100, 0x104),
            Err(SendWindowError::InvalidAcknowledgement)
        );
        assert_eq!(window.segment(0), Some(before));
    }

    #[test]
    fn send_window_counts_syn_and_fin_sequence_space_independently() {
        let mut window = SendWindow::new();
        window.queue(10, SYN, &[]).unwrap();
        assert_eq!(window.segment(0).unwrap().sequence_length(), 1);
        assert_eq!(window.data_bytes_in_flight(), 0);
        assert_eq!(window.acknowledged_data_bytes(11, 10, 11), Some(0));
        assert_eq!(
            window.acknowledge(11, 10, 11).unwrap().acknowledged_flags,
            SYN
        );
        window.queue(11, ACK | PSH, b"hello").unwrap();
        window.queue(16, FIN | ACK, &[]).unwrap();
        assert_eq!(window.segment(1).unwrap().sequence_length(), 1);
        assert_eq!(window.data_bytes_in_flight(), 5);
        assert_eq!(window.acknowledged_data_bytes(16, 11, 17), Some(5));

        let data_ack = window.acknowledge(16, 11, 17).unwrap();
        assert_eq!(data_ack.advanced, 5);
        assert_eq!(data_ack.acknowledged_flags, ACK | PSH);
        assert_eq!(window.len(), 1);
        assert_eq!(window.acknowledged_data_bytes(17, 16, 17), Some(0));
        let fin_ack = window.acknowledge(17, 16, 17).unwrap();
        assert_eq!(fin_ack.acknowledged_flags, FIN | ACK);
        assert!(window.is_empty());
    }

    #[test]
    fn fast_retransmit_triggers_at_three_duplicate_acks_once_per_ack_edge() {
        let mut recovery = FastRetransmit::new();
        recovery.reset_baseline(100, 64);

        assert!(!recovery.observe_ack(100, 100, 356, ACK, 0, 64, true));
        assert!(!recovery.observe_ack(100, 100, 356, ACK, 0, 64, true));
        assert!(recovery.observe_ack(100, 100, 356, ACK, 0, 64, true));
        assert!(!recovery.observe_ack(100, 100, 356, ACK, 0, 64, true));
        assert_eq!(
            recovery.duplicate_ack_count(),
            FAST_RETRANSMIT_DUP_ACK_THRESHOLD
        );
        assert!(recovery.triggered());
        assert!(recovery.is_duplicate_ack_in_recovery(100, 100, 356, ACK, 0, 64, true));
        assert!(!recovery.is_duplicate_ack_in_recovery(100, 100, 356, ACK, 0, 32, true));
    }

    #[test]
    fn fast_retransmit_suppresses_duplicate_acks_until_data_passes_rto_edge() {
        let mut recovery = FastRetransmit::new();
        recovery.record_timeout(100, 64, 356);
        for _ in 0..6 {
            assert!(!recovery.observe_ack(100, 100, 420, ACK, 0, 64, true));
        }
        assert_eq!(recovery.duplicate_ack_count(), 0);
        assert!(!recovery.in_recovery());

        // ACK 356 covers the old flight but not bytes sent after its saved edge.
        assert!(!recovery.observe_ack(356, 100, 420, ACK, 0, 64, true));
        assert!(!recovery.observe_ack(357, 356, 420, ACK, 0, 64, true));
        assert!(!recovery.observe_ack(357, 357, 613, ACK, 0, 64, true));
        assert!(!recovery.observe_ack(357, 357, 613, ACK, 0, 64, true));
        assert!(recovery.observe_ack(357, 357, 613, ACK, 0, 64, true));
    }

    #[test]
    fn fast_retransmit_restarts_after_partial_ack_across_sequence_wrap() {
        let mut recovery = FastRetransmit::new();
        recovery.reset_baseline(0xffff_ffe0, 64);

        assert!(!recovery.observe_ack(0xffff_ffe0, 0xffff_ffe0, 0x40, ACK, 0, 64, true));
        assert!(!recovery.observe_ack(0xffff_ffe0, 0xffff_ffe0, 0x40, ACK, 0, 64, true));
        // This advances 32 bytes into the first segment and crosses 0xffffffff.
        assert!(!recovery.observe_ack(0, 0xffff_ffe0, 0x40, ACK, 0, 64, true));
        assert!(!recovery.observe_ack(0, 0, 0x40, ACK, 0, 64, true));
        assert!(!recovery.observe_ack(0, 0, 0x40, ACK, 0, 64, true));
        assert!(recovery.observe_ack(0, 0, 0x40, ACK, 0, 64, true));
    }

    #[test]
    fn fast_retransmit_ignores_invalid_acknowledgements_without_counting_them() {
        let mut recovery = FastRetransmit::new();
        recovery.reset_baseline(100, 64);

        assert!(!recovery.observe_ack(357, 100, 356, ACK, 0, 64, true));
        assert!(!recovery.observe_ack(99, 100, 356, ACK, 0, 64, true));
        assert_eq!(recovery.duplicate_ack_count(), 0);
        assert!(!recovery.observe_ack(100, 100, 356, ACK, 0, 64, true));
        assert!(!recovery.observe_ack(100, 100, 356, ACK, 0, 64, true));
        assert!(recovery.observe_ack(100, 100, 356, ACK, 0, 64, true));
    }

    #[test]
    fn fast_retransmit_requires_outstanding_data_pure_acks_and_stable_window() {
        let mut recovery = FastRetransmit::new();
        recovery.reset_baseline(100, 64);

        assert!(!recovery.observe_ack(100, 100, 100, ACK, 0, 64, true));
        assert!(!recovery.observe_ack(100, 100, 356, ACK, 0, 64, false));
        assert!(!recovery.observe_ack(100, 100, 356, ACK | PSH, 1, 64, true));
        assert!(!recovery.observe_ack(100, 100, 356, ACK, 0, 64, true));
        assert!(!recovery.observe_ack(100, 100, 356, ACK, 0, 64, true));
        assert!(!recovery.triggered());
        assert!(recovery.observe_ack(100, 100, 356, ACK, 0, 64, true));

        let mut changed_window = FastRetransmit::new();
        changed_window.reset_baseline(200, 128);
        assert!(!changed_window.observe_ack(200, 200, 456, ACK, 0, 128, true));
        assert!(!changed_window.observe_ack(200, 200, 456, ACK, 0, 64, true));
        assert_eq!(changed_window.duplicate_ack_count(), 0);
        assert!(!changed_window.observe_ack(200, 200, 456, ACK, 0, 64, true));
        assert!(!changed_window.observe_ack(200, 200, 456, ACK, 0, 64, true));
        assert!(changed_window.observe_ack(200, 200, 456, ACK, 0, 64, true));
    }

    #[test]
    fn zero_window_duplicate_acks_do_not_trigger_fast_retransmit() {
        let mut recovery = FastRetransmit::new();
        recovery.reset_baseline(100, 0);

        for _ in 0..6 {
            assert!(!recovery.observe_ack(100, 100, 356, ACK, 0, 0, true));
        }
        assert_eq!(recovery.duplicate_ack_count(), 0);
        assert!(!recovery.triggered());

        // Once a non-zero window is advertised, ordinary duplicate ACKs must
        // still enter fast retransmit after the normal three-ACK threshold.
        assert!(!recovery.observe_ack(100, 100, 356, ACK, 0, 64, true));
        assert!(!recovery.observe_ack(100, 100, 356, ACK, 0, 64, true));
        assert!(!recovery.observe_ack(100, 100, 356, ACK, 0, 64, true));
        assert!(recovery.observe_ack(100, 100, 356, ACK, 0, 64, true));
        assert!(recovery.triggered());
    }

    #[test]
    fn fast_recovery_retransmits_each_partial_ack_hole_until_wrapped_recovery_point() {
        let base: u32 = 0xffff_ffc0;
        let recovery_point = base.wrapping_add(512);
        let mut window = SendWindow::new();
        for offset in (0..512).step_by(64) {
            let payload = [offset as u8; 64];
            window
                .queue(base.wrapping_add(offset), ACK | PSH, &payload)
                .unwrap();
        }

        let mut recovery = FastRetransmit::new();
        recovery.reset_baseline(base, 512);
        assert!(!recovery.observe_ack(base, base, recovery_point, ACK, 0, 512, true));
        assert!(!recovery.observe_ack(base, base, recovery_point, ACK, 0, 512, true));
        assert!(recovery.observe_ack(base, base, recovery_point, ACK, 0, 512, true));
        assert_eq!(recovery.recovery_point(), Some(recovery_point));

        let before_invalid = recovery;
        assert!(!recovery.observe_ack(
            recovery_point.wrapping_add(1),
            base,
            recovery_point,
            ACK,
            0,
            512,
            true,
        ));
        assert_eq!(recovery, before_invalid);
        assert!(!recovery.observe_ack(
            base.wrapping_sub(1),
            base,
            recovery_point,
            ACK,
            0,
            512,
            true,
        ));
        assert_eq!(recovery, before_invalid);

        // First hole starts at offset 128; cumulative ACK crosses the wrap edge
        // and must retransmit the newly exposed, partially trimmed queue head.
        let first_partial_ack = base.wrapping_add(128);
        assert!(recovery.observe_ack(first_partial_ack, base, recovery_point, ACK, 0, 512, true,));
        window
            .acknowledge(first_partial_ack, base, recovery_point)
            .unwrap();
        assert_eq!(window.segment(0).unwrap().sequence, first_partial_ack);
        assert_eq!(window.segment(0).unwrap().length, 64);
        assert!(!recovery.observe_ack(
            first_partial_ack,
            first_partial_ack,
            recovery_point,
            ACK,
            0,
            512,
            true,
        ));

        // The second missing segment at offset 320 becomes the queue head only
        // after a second partial ACK, and is independently retransmit-eligible.
        let second_partial_ack = base.wrapping_add(320);
        assert!(recovery.observe_ack(
            second_partial_ack,
            first_partial_ack,
            recovery_point,
            ACK,
            0,
            512,
            true,
        ));
        window
            .acknowledge(second_partial_ack, first_partial_ack, recovery_point)
            .unwrap();
        assert_eq!(window.segment(0).unwrap().sequence, second_partial_ack);
        assert_eq!(window.segment(0).unwrap().length, 64);
        assert!(recovery.in_recovery());

        assert!(!recovery.observe_ack(
            recovery_point,
            second_partial_ack,
            recovery_point,
            ACK,
            0,
            512,
            true,
        ));
        window
            .acknowledge(recovery_point, second_partial_ack, recovery_point)
            .unwrap();
        assert!(window.is_empty());
        assert!(!recovery.in_recovery());
        assert_eq!(recovery.recovery_point(), None);
        assert!(!recovery.triggered());
    }

    #[test]
    fn fast_recovery_exits_when_ack_crosses_saved_edge_after_new_data_is_queued() {
        let base = 100;
        let recovery_point = base + 256;
        let next = recovery_point + 64;
        let mut recovery = FastRetransmit::new();
        recovery.reset_baseline(base, 512);
        assert!(!recovery.observe_ack(base, base, recovery_point, ACK, 0, 512, true));
        assert!(!recovery.observe_ack(base, base, recovery_point, ACK, 0, 512, true));
        assert!(recovery.observe_ack(base, base, recovery_point, ACK, 0, 512, true));

        let partial_ack = base + 64;
        assert!(recovery.observe_ack(partial_ack, base, next, ACK, 0, 512, true));
        assert!(recovery.in_recovery());
        assert!(!recovery.observe_ack(next, partial_ack, next, ACK, 0, 512, true));
        assert!(!recovery.in_recovery());
        assert_eq!(recovery.recovery_point(), None);
    }

    #[test]
    fn build_parse_round_trip_and_odd_length_payload() {
        let payload = b"bounded TCP";
        let mut output = [0u8; MAX_SEGMENT_BYTES];
        let length = build_segment(
            CLIENT,
            SERVER,
            49152,
            8080,
            0xffff_fffe,
            7,
            PSH | ACK,
            512,
            payload,
            &mut output,
        )
        .unwrap();
        let parsed = parse_segment(CLIENT, SERVER, &output[..length]).unwrap();
        assert_eq!(parsed.source_port, 49152);
        assert_eq!(parsed.destination_port, 8080);
        assert_eq!(parsed.sequence, 0xffff_fffe);
        assert_eq!(parsed.acknowledgement, 7);
        assert_eq!(parsed.flags, PSH | ACK);
        assert_eq!(parsed.window, 512);
        assert_eq!(parsed.payload, payload);
    }

    #[test]
    fn control_flags_use_standard_wire_bits() {
        assert_eq!(FIN, 0x01);
        assert_eq!(RST, 0x04);
        assert_eq!(URG, 0x20);
    }

    #[test]
    fn bounded_stream_and_mss_constants_match_segment_capacity() {
        assert_eq!(MSS_BYTES, 64);
        assert_eq!(MAX_STREAM_BYTES, 8192);
        assert_eq!(MAX_SHELL_STREAM_BYTES, 512);
        assert_eq!(MAX_SEGMENT_BYTES, HEADER_BYTES + MAX_PAYLOAD_BYTES);
        assert!(MSS_BYTES <= MAX_PAYLOAD_BYTES);
        assert!(MAX_STREAM_BYTES >= MSS_BYTES);

        let payload = [0x5a; MSS_BYTES];
        let mut output = [0u8; MAX_SEGMENT_BYTES];
        let length = build_segment(
            CLIENT,
            SERVER,
            49152,
            8080,
            100,
            200,
            PSH | ACK,
            512,
            &payload,
            &mut output,
        )
        .unwrap();
        let parsed = parse_segment(CLIENT, SERVER, &output[..length]).unwrap();
        assert_eq!(parsed.payload, &payload);
        assert_eq!(parsed.payload.len(), MSS_BYTES);
    }

    #[test]
    fn retry_lifetime_covers_the_complete_exponential_backoff_schedule() {
        assert_eq!(RETRY_POLL_LIMIT, 10_000_000);
        assert_eq!(MAX_RETRANSMISSIONS, 3);
        assert_eq!(SERVER_IDLE_POLL_LIMIT, 15_000_000);
        assert_eq!(MAX_RETRY_LIFETIME_TICKS, 4_500);
        assert_eq!(TCP_MAX_RETRY_LIFETIME_TICKS, 24_000);
        assert_eq!(retry_lifetime_ticks(200, 1, MAX_RETRANSMISSIONS), 1_400);
        assert_eq!(retry_lifetime_ticks(0, 0, MAX_RETRANSMISSIONS), 1_500);
        assert_eq!(
            retry_lifetime_ticks(RTO_MAX_TICKS, 0, MAX_RETRANSMISSIONS),
            24_000
        );
        assert_eq!(retry_lifetime_ticks(200, 4, MAX_RETRANSMISSIONS), 0);
    }

    #[test]
    fn checksum_binds_both_addresses_and_rejects_corruption() {
        let mut output = [0u8; MAX_SEGMENT_BYTES];
        let length = build_segment(
            CLIENT,
            SERVER,
            1000,
            2000,
            1,
            2,
            ACK,
            96,
            b"hello",
            &mut output,
        )
        .unwrap();
        assert!(parse_segment(CLIENT, SERVER, &output[..length]).is_ok());
        assert_eq!(
            parse_segment([192, 0, 2, 3], SERVER, &output[..length]),
            Err(Error::InvalidChecksum)
        );
        output[length - 1] ^= 1;
        assert_eq!(
            parse_segment(CLIENT, SERVER, &output[..length]),
            Err(Error::InvalidChecksum)
        );
    }

    #[test]
    fn rejects_truncation_bad_data_offset_oversize_and_small_output() {
        assert_eq!(
            parse_segment(CLIENT, SERVER, &[0; HEADER_BYTES - 1]),
            Err(Error::Truncated)
        );
        let mut bad_offset = [0u8; HEADER_BYTES];
        bad_offset[12] = 4 << 4;
        assert_eq!(
            parse_segment(CLIENT, SERVER, &bad_offset),
            Err(Error::InvalidHeaderLength)
        );
        let mut short = [0u8; HEADER_BYTES - 1];
        assert_eq!(
            build_segment(CLIENT, SERVER, 1, 2, 0, 0, SYN, 96, b"", &mut short),
            Err(Error::OutputBufferTooSmall)
        );
        let mut full = [0u8; MAX_SEGMENT_BYTES];
        assert_eq!(
            build_segment(
                CLIENT,
                SERVER,
                1,
                2,
                0,
                0,
                ACK,
                96,
                &[0; MAX_PAYLOAD_BYTES + 1],
                &mut full
            ),
            Err(Error::PayloadTooLarge)
        );
    }

    #[test]
    fn checksum_handles_empty_and_odd_segments() {
        assert_eq!(
            tcp_checksum(CLIENT, SERVER, &[]),
            tcp_checksum(CLIENT, SERVER, &[])
        );
        let mut output = [0u8; MAX_SEGMENT_BYTES];
        let length = build_segment(CLIENT, SERVER, 1, 2, 0, 0, ACK, 0, b"x", &mut output).unwrap();
        assert_eq!(tcp_checksum(CLIENT, SERVER, &output[..length]), 0);
    }

    #[test]
    fn receive_window_acceptability_uses_serial_arithmetic_and_zero_window_rules() {
        assert!(sequence_segment_in_receive_window(
            0xffff_fffe,
            1,
            0xffff_fffe,
            4
        ));
        assert!(sequence_segment_in_receive_window(
            0xffff_fffd,
            2,
            0xffff_fffe,
            1
        ));
        assert!(sequence_segment_in_receive_window(
            0xffff_ffff,
            2,
            0xffff_fffe,
            2
        ));
        assert!(!sequence_segment_in_receive_window(0, 1, 0xffff_fffe, 2));
        assert!(!sequence_segment_in_receive_window(
            0xffff_fffc,
            2,
            0xffff_fffe,
            1
        ));
        assert!(sequence_segment_in_receive_window(7, 0, 7, 0));
        assert!(!sequence_segment_in_receive_window(8, 0, 7, 0));
        assert!(!sequence_segment_in_receive_window(7, 1, 7, 0));
        assert!(sequence_segment_in_receive_window(7, 0, 7, 4));
        assert!(!sequence_segment_in_receive_window(11, 0, 7, 4));
    }

    #[test]
    fn out_of_order_and_overlapping_segments_reassemble_exact_stream_once() {
        let origin = 0xffff_fffe;
        let mut reassembly = ReceiveReassembly::new();
        reassembly.begin(origin);
        let mut output = [0u8; 16];
        let mut receive_next = origin;
        let mut received_length = 0;
        let mut peer_fin = false;
        let mut message_ready = false;

        let queued = reassembly
            .process(
                origin.wrapping_add(1),
                b"bcdef",
                ACK | PSH,
                &mut output,
                16,
                &mut receive_next,
                &mut received_length,
                &mut peer_fin,
                &mut message_ready,
            )
            .unwrap();
        assert_eq!(queued.inserted_bytes, 5);
        assert!(queued.buffered_out_of_order);
        assert_eq!(queued.advanced_bytes, 0);
        assert_eq!(receive_next, origin);
        assert!(!message_ready);
        assert_eq!(advertised_receive_window(16, received_length), 16);

        let duplicate = reassembly
            .process(
                origin.wrapping_add(1),
                b"bcdef",
                ACK | PSH,
                &mut output,
                16,
                &mut receive_next,
                &mut received_length,
                &mut peer_fin,
                &mut message_ready,
            )
            .unwrap();
        assert_eq!(duplicate.inserted_bytes, 0);
        assert_eq!(duplicate.duplicate_bytes, 5);
        assert_eq!(receive_next, origin);

        let completed = reassembly
            .process(
                origin,
                b"abcdef",
                ACK | PSH,
                &mut output,
                16,
                &mut receive_next,
                &mut received_length,
                &mut peer_fin,
                &mut message_ready,
            )
            .unwrap();
        assert_eq!(completed.inserted_bytes, 1);
        assert_eq!(completed.duplicate_bytes, 5);
        assert_eq!(completed.conflicting_bytes, 0);
        assert_eq!(completed.advanced_bytes, 6);
        assert_eq!(&output[..received_length], b"abcdef");
        assert_eq!(receive_next, origin.wrapping_add(6));
        assert!(message_ready);
        assert_eq!(advertised_receive_window(16, received_length), 10);
    }

    #[test]
    fn old_prefix_is_trimmed_and_conflicting_overlap_keeps_first_arrival() {
        let origin = 100;
        let mut reassembly = ReceiveReassembly::new();
        reassembly.begin(origin);
        let mut output = [0u8; 16];
        let mut receive_next = origin;
        let mut received_length = 0;
        let mut peer_fin = false;
        let mut message_ready = false;

        let overlap = reassembly
            .process(
                origin.wrapping_sub(2),
                b"zzab",
                ACK,
                &mut output,
                16,
                &mut receive_next,
                &mut received_length,
                &mut peer_fin,
                &mut message_ready,
            )
            .unwrap();
        assert_eq!(overlap.trimmed_bytes, 2);
        assert_eq!(overlap.advanced_bytes, 2);
        assert_eq!(&output[..2], b"ab");
        assert_eq!(receive_next, origin + 2);

        let mut later_gap = ReceiveReassembly::new();
        later_gap.begin(origin);
        let mut gap_output = [0u8; 16];
        let mut gap_next = origin;
        let mut gap_length = 0;
        let mut gap_fin = false;
        let mut gap_ready = false;
        later_gap
            .process(
                origin + 2,
                b"cd",
                ACK,
                &mut gap_output,
                16,
                &mut gap_next,
                &mut gap_length,
                &mut gap_fin,
                &mut gap_ready,
            )
            .unwrap();
        let filled = later_gap
            .process(
                origin,
                b"abXd",
                ACK,
                &mut gap_output,
                16,
                &mut gap_next,
                &mut gap_length,
                &mut gap_fin,
                &mut gap_ready,
            )
            .unwrap();
        assert_eq!(filled.conflicting_bytes, 1);
        assert_eq!(filled.duplicate_bytes, 1);
        assert_eq!(&gap_output[..gap_length], b"abcd");
        assert_eq!(gap_next, origin + 4);
    }

    #[test]
    fn psh_and_fin_wait_for_every_preceding_byte_even_across_sequence_wrap() {
        let origin = 0xffff_fffc;
        let mut reassembly = ReceiveReassembly::new();
        reassembly.begin(origin);
        let mut output = [0u8; 8];
        let mut receive_next = origin;
        let mut received_length = 0;
        let mut peer_fin = false;
        let mut message_ready = false;

        let queued = reassembly
            .process(
                origin.wrapping_add(3),
                b"d",
                ACK | PSH | FIN,
                &mut output,
                8,
                &mut receive_next,
                &mut received_length,
                &mut peer_fin,
                &mut message_ready,
            )
            .unwrap();
        assert!(queued.fin_queued);
        assert!(queued.push_deferred);
        assert!(!queued.fin_consumed);
        assert_eq!(receive_next, origin);
        assert!(!peer_fin);
        assert!(!message_ready);

        let completed = reassembly
            .process(
                origin,
                b"abc",
                ACK,
                &mut output,
                8,
                &mut receive_next,
                &mut received_length,
                &mut peer_fin,
                &mut message_ready,
            )
            .unwrap();
        assert_eq!(completed.advanced_bytes, 4);
        assert!(completed.push_ready);
        assert!(completed.fin_consumed);
        assert_eq!(&output[..received_length], b"abcd");
        assert_eq!(receive_next, origin.wrapping_add(5));
        assert!(peer_fin);
        assert!(message_ready);
    }

    #[test]
    fn consumed_prefix_rebases_out_of_order_fin_and_reopens_window_across_wrap() {
        let origin = 0xffff_fffc;
        let mut reassembly = ReceiveReassembly::new();
        reassembly.begin(origin);
        let mut output = [0u8; 16];
        let mut receive_next = origin;
        let mut received_length = 0;
        let mut peer_fin = false;
        let mut message_ready = false;

        reassembly
            .process(
                origin,
                b"abcdefgh",
                ACK | PSH,
                &mut output,
                16,
                &mut receive_next,
                &mut received_length,
                &mut peer_fin,
                &mut message_ready,
            )
            .unwrap();
        assert_eq!(reassembly.buffered_bytes(16), 8);
        assert_eq!(advertised_receive_window(16, received_length), 8);
        reassembly
            .process(
                origin.wrapping_add(12),
                b"mnop",
                ACK,
                &mut output,
                16,
                &mut receive_next,
                &mut received_length,
                &mut peer_fin,
                &mut message_ready,
            )
            .unwrap();
        let queued_fin = reassembly
            .process(
                origin.wrapping_add(16),
                b"",
                ACK | FIN,
                &mut output,
                16,
                &mut receive_next,
                &mut received_length,
                &mut peer_fin,
                &mut message_ready,
            )
            .unwrap();
        assert!(queued_fin.fin_queued);
        assert!(!peer_fin);
        assert_eq!(reassembly.buffered_bytes(16), 12);
        assert_eq!(advertised_receive_window(16, received_length), 8);

        reassembly
            .consume_prefix(
                5,
                &mut output,
                16,
                &mut receive_next,
                &mut received_length,
                peer_fin,
            )
            .unwrap();
        assert_eq!(receive_next, origin.wrapping_add(8));
        assert_eq!(received_length, 3);
        assert_eq!(reassembly.buffered_bytes(16), 7);
        assert_eq!(advertised_receive_window(16, received_length), 13);
        assert_eq!(&output[..3], b"fgh");
        assert_eq!(reassembly.pending_fin_offset, Some(11));

        let completed = reassembly
            .process(
                receive_next,
                b"ijklmnop",
                ACK,
                &mut output,
                16,
                &mut receive_next,
                &mut received_length,
                &mut peer_fin,
                &mut message_ready,
            )
            .unwrap();
        assert_eq!(completed.advanced_bytes, 8);
        assert_eq!(completed.duplicate_bytes, 4);
        assert!(completed.fin_consumed);
        assert!(peer_fin);
        assert_eq!(received_length, 11);
        assert_eq!(receive_next, origin.wrapping_add(17));
        assert_eq!(&output[..received_length], b"fghijklmnop");
        assert_eq!(reassembly.buffered_bytes(16), 11);
    }

    #[test]
    fn receive_capacity_trims_right_edge_and_exact_fin_closes_zero_window() {
        let origin = 400;
        let mut reassembly = ReceiveReassembly::new();
        reassembly.begin(origin);
        let mut output = [0u8; 4];
        let mut receive_next = origin;
        let mut received_length = 0;
        let mut peer_fin = false;
        let mut message_ready = false;

        let trimmed = reassembly
            .process(
                origin + 3,
                b"xy",
                ACK,
                &mut output,
                4,
                &mut receive_next,
                &mut received_length,
                &mut peer_fin,
                &mut message_ready,
            )
            .unwrap();
        assert_eq!(trimmed.inserted_bytes, 1);
        assert_eq!(trimmed.trimmed_bytes, 1);
        assert_eq!(advertised_receive_window(4, received_length), 4);

        reassembly
            .process(
                origin,
                b"abc",
                ACK,
                &mut output,
                4,
                &mut receive_next,
                &mut received_length,
                &mut peer_fin,
                &mut message_ready,
            )
            .unwrap();
        assert_eq!(&output, b"abcx");
        assert_eq!(receive_next, origin + 4);
        assert_eq!(advertised_receive_window(4, received_length), 0);
        let fin = reassembly
            .process(
                receive_next,
                b"",
                ACK | FIN,
                &mut output,
                4,
                &mut receive_next,
                &mut received_length,
                &mut peer_fin,
                &mut message_ready,
            )
            .unwrap();
        assert!(fin.fin_consumed);
        assert!(peer_fin);
        assert_eq!(receive_next, origin + 5);
    }

    #[test]
    fn clearing_reassembly_removes_pending_data_and_control_markers() {
        let mut reassembly = ReceiveReassembly::new();
        reassembly.begin(10);
        let mut output = [0u8; 8];
        let mut receive_next = 10;
        let mut received_length = 0;
        let mut peer_fin = false;
        let mut message_ready = false;
        reassembly
            .process(
                12,
                b"cd",
                ACK | PSH | FIN,
                &mut output,
                8,
                &mut receive_next,
                &mut received_length,
                &mut peer_fin,
                &mut message_ready,
            )
            .unwrap();
        reassembly.clear();
        assert_eq!(
            reassembly.process(
                10,
                b"x",
                ACK,
                &mut output,
                8,
                &mut receive_next,
                &mut received_length,
                &mut peer_fin,
                &mut message_ready,
            ),
            Err(ReassemblyError::NotInitialized)
        );

        reassembly.begin(20);
        output.fill(0);
        receive_next = 20;
        received_length = 0;
        peer_fin = false;
        message_ready = false;
        let fresh = reassembly
            .process(
                20,
                b"z",
                ACK,
                &mut output,
                8,
                &mut receive_next,
                &mut received_length,
                &mut peer_fin,
                &mut message_ready,
            )
            .unwrap();
        assert_eq!(fresh.inserted_bytes, 1);
        assert_eq!(fresh.advanced_bytes, 1);
        assert_eq!(&output[..received_length], b"z");
        assert!(!peer_fin);
        assert!(!message_ready);
    }

    #[test]
    fn reset_for_ack_segment_uses_acknowledgement_as_sequence() {
        let received = Segment {
            source_port: 1000,
            destination_port: 2000,
            sequence: 0xffff_fffc,
            acknowledgement: 0x1234_5678,
            flags: ACK | FIN | PSH,
            window: 4096,
            payload: b"ignored for ACK reset sequence",
        };
        assert_eq!(reset_response_fields(received), Some((0x1234_5678, 0, RST)));
    }

    #[test]
    fn reset_for_non_ack_counts_payload_syn_and_fin_with_sequence_wrap() {
        let received = Segment {
            source_port: 1000,
            destination_port: 2000,
            sequence: 0xffff_fffd,
            acknowledgement: 0,
            flags: SYN | FIN | PSH,
            window: 4096,
            payload: b"abc",
        };
        assert_eq!(reset_response_fields(received), Some((0, 2, RST | ACK)));
    }

    #[test]
    fn reset_is_not_sent_in_response_to_an_incoming_rst() {
        let received = Segment {
            source_port: 1000,
            destination_port: 2000,
            sequence: 1,
            acknowledgement: 2,
            flags: RST,
            window: 0,
            payload: b"",
        };
        assert_eq!(reset_response_fields(received), None);
    }

    #[test]
    fn persist_timer_uses_elapsed_rto_ticks_and_exponentially_backs_off_and_caps() {
        let mut timer = PersistTimer::new();
        let start = 10_000;
        timer.arm(start, 300);
        assert_eq!(timer.interval_ticks(), 300);
        assert!(!timer.probe_due(start + 299));
        let first = start + 300;
        assert!(timer.probe_due(first));
        timer.record_probe(first);
        assert_eq!(timer.interval_ticks(), 600);
        assert!(!timer.probe_due(first + 599));
        let second = first + 600;
        assert!(timer.probe_due(second));
        timer.record_probe(second);
        assert_eq!(timer.interval_ticks(), 1_200);
        for attempt in 0..8 {
            timer.record_probe(second.wrapping_add(attempt));
        }
        assert_eq!(timer.interval_ticks(), PERSIST_MAX_TICKS);
        timer.reset();
        assert!(!timer.is_armed());
        assert_eq!(timer.interval_ticks(), PERSIST_INITIAL_TICKS);
    }

    #[test]
    fn window_update_rejects_stale_sequence_or_ack_and_accepts_wraparound() {
        let mut update = WindowUpdate::new();
        assert!(update.accept(0xffff_fffe, 0xffff_ffff));
        assert!(!update.accept(0xffff_fffd, 0));
        assert!(!update.accept(0xffff_fffe, 0xffff_fffe));
        assert!(update.accept(0xffff_fffe, 0));
        assert!(update.accept(1, 0xffff_ffff));
        assert!(!update.accept(0, 0));
        assert!(update.accept(1, 0));
    }
}
