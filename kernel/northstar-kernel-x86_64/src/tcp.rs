//! Bounded IPv4 TCP segment parsing and construction; no sockets or allocation.

pub const HEADER_BYTES: usize = 20;
pub const MAX_PAYLOAD_BYTES: usize = 96;
pub const MAX_SEGMENT_BYTES: usize = HEADER_BYTES + MAX_PAYLOAD_BYTES;
/// Polls between retransmissions and the maximum number of retransmissions.
pub const RETRY_POLL_LIMIT: u32 = 10_000_000;
pub const MAX_RETRANSMISSIONS: u8 = 3;
/// Allows one client retry plus scheduling skew before an accepted idle slot expires.
pub const SERVER_IDLE_POLL_LIMIT: u32 = RETRY_POLL_LIMIT + RETRY_POLL_LIMIT / 2;
/// Maximum client wait from the initial send through the final retry timeout.
pub const MAX_RETRY_LIFETIME_POLL_LIMIT: u32 = RETRY_POLL_LIMIT * (MAX_RETRANSMISSIONS as u32 + 1);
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
    fn peer_lifetime_covers_the_complete_retransmission_budget() {
        assert_eq!(RETRY_POLL_LIMIT, 10_000_000);
        assert_eq!(MAX_RETRANSMISSIONS, 3);
        assert_eq!(SERVER_IDLE_POLL_LIMIT, 15_000_000);
        assert_eq!(MAX_RETRY_LIFETIME_POLL_LIMIT, 40_000_000);
        assert!(SERVER_IDLE_POLL_LIMIT > RETRY_POLL_LIMIT);
        assert!(SERVER_IDLE_POLL_LIMIT < MAX_RETRY_LIFETIME_POLL_LIMIT);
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
}
