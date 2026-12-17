//! Bounded DNS-over-UDP A-query wire helpers. No heap, sockets, or user pointers.

pub const DNS_HEADER_BYTES: usize = 12;
pub const MAX_DNS_PACKET_BYTES: usize = 512;
pub const MAX_DNS_NAME_BYTES: usize = 253;
const MAX_DNS_WIRE_NAME_BYTES: usize = 255;
const MAX_DNS_RECORDS: usize = 32;
const DNS_TYPE_A: u16 = 1;
const DNS_CLASS_IN: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidName,
    BufferTooSmall,
    PacketTooShort,
    PacketTooLarge,
    TransactionMismatch,
    NotResponse,
    UnsupportedOpcode,
    TruncatedResponse,
    InvalidFlags,
    InvalidQuestionCount,
    QuestionMismatch,
    UnsupportedQuestion,
    NameNotFound,
    ServerFailure,
    UnsupportedResponseCode(u8),
    TooManyRecords,
    InvalidCompression,
    TruncatedName,
    TruncatedRecord,
    InvalidARecordLength,
    NoARecord,
    TrailingData,
}

impl Error {
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::InvalidName => b"invalid_name",
            Self::BufferTooSmall => b"buffer_too_small",
            Self::PacketTooShort => b"packet_too_short",
            Self::PacketTooLarge => b"packet_too_large",
            Self::TransactionMismatch => b"transaction_mismatch",
            Self::NotResponse => b"not_a_response",
            Self::UnsupportedOpcode => b"unsupported_opcode",
            Self::TruncatedResponse => b"truncated_response",
            Self::InvalidFlags => b"invalid_flags",
            Self::InvalidQuestionCount => b"invalid_question_count",
            Self::QuestionMismatch => b"question_mismatch",
            Self::UnsupportedQuestion => b"unsupported_question",
            Self::NameNotFound => b"name_not_found",
            Self::ServerFailure => b"server_failure",
            Self::UnsupportedResponseCode(_) => b"unsupported_response_code",
            Self::TooManyRecords => b"too_many_records",
            Self::InvalidCompression => b"invalid_compression",
            Self::TruncatedName => b"truncated_name",
            Self::TruncatedRecord => b"truncated_record",
            Self::InvalidARecordLength => b"invalid_a_record_length",
            Self::NoARecord => b"no_a_record",
            Self::TrailingData => b"trailing_data",
        }
    }
}

/// Build one standard recursive-desired A/IN question into a fixed caller buffer.
pub fn build_query(output: &mut [u8], transaction_id: u16, name: &[u8]) -> Result<usize, Error> {
    if output.len() < DNS_HEADER_BYTES {
        return Err(Error::BufferTooSmall);
    }
    let mut qname = [0u8; MAX_DNS_WIRE_NAME_BYTES];
    let qname_length = encode_name(name, &mut qname)?;
    let length = DNS_HEADER_BYTES
        .checked_add(qname_length)
        .and_then(|value| value.checked_add(4))
        .ok_or(Error::BufferTooSmall)?;
    if length > output.len() || length > MAX_DNS_PACKET_BYTES {
        return Err(Error::BufferTooSmall);
    }
    output[..length].fill(0);
    output[0..2].copy_from_slice(&transaction_id.to_be_bytes());
    output[2..4].copy_from_slice(&0x0100u16.to_be_bytes()); // RD=1, standard query.
    output[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1.
    output[DNS_HEADER_BYTES..DNS_HEADER_BYTES + qname_length]
        .copy_from_slice(&qname[..qname_length]);
    output[DNS_HEADER_BYTES + qname_length..DNS_HEADER_BYTES + qname_length + 2]
        .copy_from_slice(&DNS_TYPE_A.to_be_bytes());
    output[DNS_HEADER_BYTES + qname_length + 2..length]
        .copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Ok(length)
}

/// Parse one bounded DNS response and return a direct A/IN answer for the exact question.
/// CNAME traversal, TCP fallback, EDNS, and multiple questions are intentionally unsupported.
pub fn parse_response(
    packet: &[u8],
    expected_transaction_id: u16,
    expected_name: &[u8],
) -> Result<[u8; 4], Error> {
    if packet.len() < DNS_HEADER_BYTES {
        return Err(Error::PacketTooShort);
    }
    if packet.len() > MAX_DNS_PACKET_BYTES {
        return Err(Error::PacketTooLarge);
    }
    let transaction_id = u16::from_be_bytes([packet[0], packet[1]]);
    if transaction_id != expected_transaction_id {
        return Err(Error::TransactionMismatch);
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return Err(Error::NotResponse);
    }
    if (flags >> 11) & 0x0f != 0 {
        return Err(Error::UnsupportedOpcode);
    }
    if flags & 0x0200 != 0 {
        return Err(Error::TruncatedResponse);
    }
    // Bit 6 is the reserved Z bit; AD and CD are valid DNSSEC-related flags.
    if flags & 0x0040 != 0 {
        return Err(Error::InvalidFlags);
    }
    let question_count = u16::from_be_bytes([packet[4], packet[5]]);
    let answer_count = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let authority_count = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let additional_count = u16::from_be_bytes([packet[10], packet[11]]) as usize;
    if question_count != 1 {
        return Err(Error::InvalidQuestionCount);
    }
    let total_records = answer_count
        .checked_add(authority_count)
        .and_then(|value| value.checked_add(additional_count))
        .ok_or(Error::TooManyRecords)?;
    if total_records > MAX_DNS_RECORDS {
        return Err(Error::TooManyRecords);
    }

    let mut expected_wire = [0u8; MAX_DNS_WIRE_NAME_BYTES];
    let expected_length = encode_name(expected_name, &mut expected_wire)?;
    let mut cursor = DNS_HEADER_BYTES;
    let mut question_wire = [0u8; MAX_DNS_WIRE_NAME_BYTES];
    let question_length = decode_name(packet, &mut cursor, &mut question_wire)?;
    if !same_name(
        &question_wire[..question_length],
        &expected_wire[..expected_length],
    ) {
        return Err(Error::QuestionMismatch);
    }
    let question_tail = packet
        .get(cursor..cursor.checked_add(4).ok_or(Error::TruncatedRecord)?)
        .ok_or(Error::TruncatedRecord)?;
    if u16::from_be_bytes([question_tail[0], question_tail[1]]) != DNS_TYPE_A
        || u16::from_be_bytes([question_tail[2], question_tail[3]]) != DNS_CLASS_IN
    {
        return Err(Error::UnsupportedQuestion);
    }
    cursor += 4;

    let response_code = (flags & 0x000f) as u8;

    let mut address = None;
    for record_index in 0..total_records {
        let mut owner = [0u8; MAX_DNS_WIRE_NAME_BYTES];
        let owner_length = decode_name(packet, &mut cursor, &mut owner)?;
        let fixed = packet
            .get(cursor..cursor.checked_add(10).ok_or(Error::TruncatedRecord)?)
            .ok_or(Error::TruncatedRecord)?;
        let record_type = u16::from_be_bytes([fixed[0], fixed[1]]);
        let record_class = u16::from_be_bytes([fixed[2], fixed[3]]);
        let data_length = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        cursor += 10;
        let data_end = cursor
            .checked_add(data_length)
            .ok_or(Error::TruncatedRecord)?;
        let data = packet.get(cursor..data_end).ok_or(Error::TruncatedRecord)?;
        cursor = data_end;

        if record_index < answer_count && record_type == DNS_TYPE_A && record_class == DNS_CLASS_IN
        {
            if data_length != 4 {
                return Err(Error::InvalidARecordLength);
            }
            if same_name(&owner[..owner_length], &expected_wire[..expected_length])
                && address.is_none()
            {
                address = Some(data.try_into().unwrap());
            }
        }
    }
    if cursor != packet.len() {
        return Err(Error::TrailingData);
    }
    match response_code {
        0 => address.ok_or(Error::NoARecord),
        2 => Err(Error::ServerFailure),
        3 => Err(Error::NameNotFound),
        code => Err(Error::UnsupportedResponseCode(code)),
    }
}

fn encode_name(name: &[u8], output: &mut [u8; MAX_DNS_WIRE_NAME_BYTES]) -> Result<usize, Error> {
    if name.is_empty()
        || name.len() > MAX_DNS_NAME_BYTES
        || name[0] == b'.'
        || name[name.len() - 1] == b'.'
    {
        return Err(Error::InvalidName);
    }
    let mut output_cursor = 0usize;
    let mut label_start = 0usize;
    for index in 0..=name.len() {
        if index != name.len() && name[index] != b'.' {
            let byte = name[index];
            if !byte.is_ascii_alphanumeric() && byte != b'-' {
                return Err(Error::InvalidName);
            }
            continue;
        }
        let label_length = index - label_start;
        if label_length == 0
            || label_length > 63
            || name[label_start] == b'-'
            || name[index - 1] == b'-'
        {
            return Err(Error::InvalidName);
        }
        if output_cursor + 1 + label_length + 1 > output.len() {
            return Err(Error::InvalidName);
        }
        output[output_cursor] = label_length as u8;
        output_cursor += 1;
        output[output_cursor..output_cursor + label_length]
            .copy_from_slice(&name[label_start..index]);
        output_cursor += label_length;
        label_start = index + 1;
    }
    output[output_cursor] = 0;
    output_cursor += 1;
    if output_cursor > MAX_DNS_WIRE_NAME_BYTES {
        return Err(Error::InvalidName);
    }
    Ok(output_cursor)
}

fn decode_name(
    packet: &[u8],
    cursor: &mut usize,
    output: &mut [u8; MAX_DNS_WIRE_NAME_BYTES],
) -> Result<usize, Error> {
    let mut position = *cursor;
    let mut resume = None;
    let mut written = 0usize;
    let mut pointer_hops = 0usize;
    loop {
        let length = *packet.get(position).ok_or(Error::TruncatedName)?;
        if length & 0xc0 == 0xc0 {
            let second_position = position.checked_add(1).ok_or(Error::InvalidCompression)?;
            let second = *packet.get(second_position).ok_or(Error::TruncatedName)?;
            let target = (((length & 0x3f) as usize) << 8) | second as usize;
            if target >= packet.len() {
                return Err(Error::InvalidCompression);
            }
            if resume.is_none() {
                resume = Some(position.checked_add(2).ok_or(Error::InvalidCompression)?);
            }
            pointer_hops += 1;
            if pointer_hops > 16 {
                return Err(Error::InvalidCompression);
            }
            position = target;
            continue;
        }
        if length & 0xc0 != 0 {
            return Err(Error::InvalidCompression);
        }
        position = position.checked_add(1).ok_or(Error::TruncatedName)?;
        if length == 0 {
            if written >= output.len() {
                return Err(Error::TruncatedName);
            }
            output[written] = 0;
            written += 1;
            *cursor = resume.unwrap_or(position);
            return Ok(written);
        }
        let label_length = length as usize;
        let label_end = position
            .checked_add(label_length)
            .ok_or(Error::TruncatedName)?;
        let label = packet
            .get(position..label_end)
            .ok_or(Error::TruncatedName)?;
        let output_end = written
            .checked_add(1 + label_length)
            .ok_or(Error::TruncatedName)?;
        if output_end >= output.len() {
            return Err(Error::TruncatedName);
        }
        output[written] = length;
        output[written + 1..output_end].copy_from_slice(label);
        written = output_end;
        position = label_end;
    }
}

fn same_name(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(left, right)| left.to_ascii_lowercase() == right.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(name: &[u8], transaction_id: u16, address: [u8; 4]) -> Vec<u8> {
        let mut query = [0u8; MAX_DNS_PACKET_BYTES];
        let query_length = build_query(&mut query, transaction_id, name).unwrap();
        let mut packet = Vec::new();
        packet.extend_from_slice(&transaction_id.to_be_bytes());
        packet.extend_from_slice(&0x8180u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&query[DNS_HEADER_BYTES..query_length]);
        packet.extend_from_slice(&[0xc0, 0x0c]);
        packet.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&60u32.to_be_bytes());
        packet.extend_from_slice(&4u16.to_be_bytes());
        packet.extend_from_slice(&address);
        packet
    }

    #[test]
    fn builds_a_single_recursive_desired_question() {
        let mut output = [0xa5; 512];
        let length = build_query(&mut output, 0x1234, b"northstar.test").unwrap();
        assert_eq!(
            &output[..12],
            &[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            &output[12..length],
            &[
                9, b'n', b'o', b'r', b't', b'h', b's', b't', b'a', b'r', 4, b't', b'e', b's', b't',
                0, 0, 1, 0, 1
            ]
        );
        assert!(output[length..].iter().all(|byte| *byte == 0xa5));
    }

    #[test]
    fn rejects_invalid_names_and_short_output() {
        for name in [
            b"".as_slice(),
            b".example",
            b"example.",
            b"a..b",
            b"-bad.test",
            b"bad-.test",
            b"bad_name.test",
        ] {
            assert_eq!(
                build_query(&mut [0; 512], 7, name),
                Err(Error::InvalidName),
                "{name:?}"
            );
        }
        assert_eq!(
            build_query(&mut [0; 10], 7, b"a.test"),
            Err(Error::BufferTooSmall)
        );
        assert_eq!(
            build_query(&mut [0; 20], 7, b"a-very-long-name-that-will-not-fit.test"),
            Err(Error::BufferTooSmall)
        );
    }

    #[test]
    fn parses_compressed_direct_a_answer_and_case_insensitive_question() {
        let packet = response(b"Northstar.Test", 0x4e53, [203, 0, 113, 42]);
        assert_eq!(
            parse_response(&packet, 0x4e53, b"northstar.test"),
            Ok([203, 0, 113, 42])
        );
        let mut dnssec_flags = packet.clone();
        dnssec_flags[3] |= 0x30; // AD and CD are defined, valid response flags.
        assert_eq!(
            parse_response(&dnssec_flags, 0x4e53, b"northstar.test"),
            Ok([203, 0, 113, 42])
        );
    }

    #[test]
    fn rejects_header_identity_and_question_mismatches() {
        let packet = response(b"northstar.test", 0x4e53, [203, 0, 113, 42]);
        assert_eq!(
            parse_response(&packet, 1, b"northstar.test"),
            Err(Error::TransactionMismatch)
        );
        let mut bad = packet.clone();
        bad[2] &= 0x7f;
        assert_eq!(
            parse_response(&bad, 0x4e53, b"northstar.test"),
            Err(Error::NotResponse)
        );
        bad = packet.clone();
        bad[2] |= 0x08;
        assert_eq!(
            parse_response(&bad, 0x4e53, b"northstar.test"),
            Err(Error::UnsupportedOpcode)
        );
        bad = packet.clone();
        bad[2] |= 0x02;
        assert_eq!(
            parse_response(&bad, 0x4e53, b"northstar.test"),
            Err(Error::TruncatedResponse)
        );
        bad = packet.clone();
        bad[3] |= 0x40; // The reserved Z bit is rejected.
        assert_eq!(
            parse_response(&bad, 0x4e53, b"northstar.test"),
            Err(Error::InvalidFlags)
        );
        bad = packet.clone();
        bad[5] = 0;
        assert_eq!(
            parse_response(&bad, 0x4e53, b"northstar.test"),
            Err(Error::InvalidQuestionCount)
        );
        assert_eq!(
            parse_response(&packet, 0x4e53, b"other.test"),
            Err(Error::QuestionMismatch)
        );
    }

    #[test]
    fn distinguishes_nxdomain_server_failure_and_unsupported_rcodes() {
        let mut packet = response(b"northstar.test", 0x4e53, [203, 0, 113, 42]);
        packet[3] = (packet[3] & 0xf0) | 3;
        assert_eq!(
            parse_response(&packet, 0x4e53, b"northstar.test"),
            Err(Error::NameNotFound)
        );
        packet[3] = (packet[3] & 0xf0) | 2;
        assert_eq!(
            parse_response(&packet, 0x4e53, b"northstar.test"),
            Err(Error::ServerFailure)
        );
        for code in [1, 4, 5, 15] {
            packet[3] = (packet[3] & 0xf0) | code;
            assert_eq!(
                parse_response(&packet, 0x4e53, b"northstar.test"),
                Err(Error::UnsupportedResponseCode(code as u8))
            );
        }
    }

    #[test]
    fn rejects_unsupported_question_type_and_class() {
        let mut packet = response(b"northstar.test", 0x4e53, [203, 0, 113, 42]);
        // The question begins at 12; the encoded name is 16 bytes.
        packet[28..30].copy_from_slice(&28u16.to_be_bytes());
        assert_eq!(
            parse_response(&packet, 0x4e53, b"northstar.test"),
            Err(Error::UnsupportedQuestion)
        );
        packet = response(b"northstar.test", 0x4e53, [203, 0, 113, 42]);
        packet[30..32].copy_from_slice(&3u16.to_be_bytes());
        assert_eq!(
            parse_response(&packet, 0x4e53, b"northstar.test"),
            Err(Error::UnsupportedQuestion)
        );
    }

    #[test]
    fn rejects_truncated_name_compression_and_resource_records() {
        let mut packet = response(b"northstar.test", 0x4e53, [203, 0, 113, 42]);
        assert_eq!(
            parse_response(&packet[..11], 0x4e53, b"northstar.test"),
            Err(Error::PacketTooShort)
        );
        let answer_start = packet.len() - 16;
        packet[answer_start] = 0xc0;
        packet[answer_start + 1] = 0xff;
        assert_eq!(
            parse_response(&packet, 0x4e53, b"northstar.test"),
            Err(Error::InvalidCompression)
        );
        packet = response(b"northstar.test", 0x4e53, [203, 0, 113, 42]);
        let answer_start = packet.len() - 16;
        packet[answer_start] = 0xc0 | ((answer_start >> 8) as u8);
        packet[answer_start + 1] = answer_start as u8;
        assert_eq!(
            parse_response(&packet, 0x4e53, b"northstar.test"),
            Err(Error::InvalidCompression)
        );
        packet = response(b"northstar.test", 0x4e53, [203, 0, 113, 42]);
        packet.truncate(packet.len() - 1);
        assert_eq!(
            parse_response(&packet, 0x4e53, b"northstar.test"),
            Err(Error::TruncatedRecord)
        );
        packet[3] = (packet[3] & 0xf0) | 3;
        assert_eq!(
            parse_response(&packet, 0x4e53, b"northstar.test"),
            Err(Error::TruncatedRecord)
        );
    }

    #[test]
    fn rejects_invalid_a_lengths_unrelated_answers_and_trailing_bytes() {
        let mut packet = response(b"northstar.test", 0x4e53, [203, 0, 113, 42]);
        let answer_start = packet.len() - 16;
        packet[answer_start + 10..answer_start + 12].copy_from_slice(&3u16.to_be_bytes());
        packet.pop();
        assert_eq!(
            parse_response(&packet, 0x4e53, b"northstar.test"),
            Err(Error::InvalidARecordLength)
        );
        packet = response(b"northstar.test", 0x4e53, [203, 0, 113, 42]);
        packet[answer_start + 1] = 0x16; // Point to the second label, not the full question name.
        assert_eq!(
            parse_response(&packet, 0x4e53, b"northstar.test"),
            Err(Error::NoARecord)
        );
        packet = response(b"northstar.test", 0x4e53, [203, 0, 113, 42]);
        packet.push(0);
        assert_eq!(
            parse_response(&packet, 0x4e53, b"northstar.test"),
            Err(Error::TrailingData)
        );
        packet = response(b"northstar.test", 0x4e53, [203, 0, 113, 42]);
        packet[3] = (packet[3] & 0xf0) | 3;
        packet.push(0);
        assert_eq!(
            parse_response(&packet, 0x4e53, b"northstar.test"),
            Err(Error::TrailingData)
        );
    }

    #[test]
    fn rejects_oversized_packets_and_excessive_record_counts() {
        assert_eq!(
            parse_response(&[0; 513], 0, b"a.test"),
            Err(Error::PacketTooLarge)
        );
        let mut packet = response(b"northstar.test", 0x4e53, [203, 0, 113, 42]);
        packet[6..8].copy_from_slice(&33u16.to_be_bytes());
        assert_eq!(
            parse_response(&packet, 0x4e53, b"northstar.test"),
            Err(Error::TooManyRecords)
        );
    }
}
