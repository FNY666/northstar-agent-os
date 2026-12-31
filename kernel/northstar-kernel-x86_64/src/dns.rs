//! Bounded DNS-over-UDP A-query wire helpers. No heap, sockets, or user pointers.

pub const DNS_HEADER_BYTES: usize = 12;
pub const MAX_DNS_PACKET_BYTES: usize = 512;
pub const MAX_DNS_NAME_BYTES: usize = 253;
const MAX_DNS_WIRE_NAME_BYTES: usize = 255;
const MAX_DNS_RECORDS: usize = 32;
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_CNAME: u16 = 5;
const DNS_CLASS_IN: u16 = 1;
const MAX_CNAME_HOPS: usize = 4;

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
    InvalidCnameRecord,
    CnameChainTooLong,
    CnameLoop,
    UnrelatedCnameRecord,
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
            Self::InvalidCnameRecord => b"invalid_cname_record",
            Self::CnameChainTooLong => b"cname_chain_too_long",
            Self::CnameLoop => b"cname_loop",
            Self::UnrelatedCnameRecord => b"unrelated_cname_record",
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

/// Parse one bounded DNS response and return an A/IN answer for the exact question.
/// At most four CNAME links are followed, and the complete chain must be in this Answer.
/// TCP fallback, EDNS, and multiple questions are intentionally unsupported.
#[inline(never)]
#[cold]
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
    let total_records = answer_count + authority_count + additional_count;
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
        .get(cursor..cursor + 4)
        .ok_or(Error::TruncatedRecord)?;
    if u16::from_be_bytes([question_tail[0], question_tail[1]]) != DNS_TYPE_A
        || u16::from_be_bytes([question_tail[2], question_tail[3]]) != DNS_CLASS_IN
    {
        return Err(Error::UnsupportedQuestion);
    }
    cursor += 4;

    let response_code = (flags & 0x000f) as u8;
    let answer_start = cursor;
    let mut answer_end = answer_start;
    let mut owner = [0u8; MAX_DNS_WIRE_NAME_BYTES];
    for record_index in 0..total_records {
        let record = read_record(packet, &mut cursor, &mut owner)?;
        if record_index < answer_count {
            answer_end = cursor;
            if record.record_type == DNS_TYPE_A
                && record.record_class == DNS_CLASS_IN
                && record.data_length() != 4
            {
                return Err(Error::InvalidARecordLength);
            }
        }
    }
    if cursor != packet.len() {
        return Err(Error::TrailingData);
    }
    match response_code {
        0 => resolve_answer(
            packet,
            answer_start,
            answer_end,
            &expected_wire,
            expected_length,
        ),
        2 => Err(Error::ServerFailure),
        3 => Err(Error::NameNotFound),
        code => Err(Error::UnsupportedResponseCode(code)),
    }
}

struct ResourceRecord {
    owner_length: usize,
    record_type: u16,
    record_class: u16,
    data_start: usize,
    data_end: usize,
}

impl ResourceRecord {
    fn data_length(&self) -> usize {
        self.data_end - self.data_start
    }
}

#[inline(never)]
fn read_record(
    packet: &[u8],
    cursor: &mut usize,
    owner: &mut [u8; MAX_DNS_WIRE_NAME_BYTES],
) -> Result<ResourceRecord, Error> {
    let owner_length = decode_name(packet, cursor, owner)?;
    let fixed_end = *cursor + 10;
    let fixed = packet
        .get(*cursor..fixed_end)
        .ok_or(Error::TruncatedRecord)?;
    let record_type = u16::from_be_bytes([fixed[0], fixed[1]]);
    let record_class = u16::from_be_bytes([fixed[2], fixed[3]]);
    let data_length = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
    let data_start = fixed_end;
    let data_end = data_start + data_length;
    packet
        .get(data_start..data_end)
        .ok_or(Error::TruncatedRecord)?;
    *cursor = data_end;
    Ok(ResourceRecord {
        owner_length,
        record_type,
        record_class,
        data_start,
        data_end,
    })
}

#[inline(never)]
fn cname_target(
    packet: &[u8],
    data_start: usize,
    data_end: usize,
    target: &mut [u8; MAX_DNS_WIRE_NAME_BYTES],
) -> Result<usize, Error> {
    let mut cursor = data_start;
    let target_length = decode_name_bounded(packet, &mut cursor, target, data_end)
        .map_err(|_| Error::InvalidCnameRecord)?;
    if cursor != data_end {
        return Err(Error::InvalidCnameRecord);
    }
    Ok(target_length)
}

#[inline(never)]
fn resolve_answer(
    packet: &[u8],
    answer_start: usize,
    answer_end: usize,
    expected_wire: &[u8; MAX_DNS_WIRE_NAME_BYTES],
    expected_length: usize,
) -> Result<[u8; 4], Error> {
    let mut current = *expected_wire;
    let mut current_length = expected_length;
    let mut visited = [[0u8; MAX_DNS_WIRE_NAME_BYTES]; MAX_CNAME_HOPS + 1];
    let mut visited_count = 0usize;

    loop {
        visited[visited_count] = current;
        visited_count += 1;

        let mut owner_record_seen = false;
        let mut address = None;
        let mut cname_start = 0usize;
        let mut cname_end = 0usize;
        let mut owner = [0u8; MAX_DNS_WIRE_NAME_BYTES];
        let mut answer_cursor = answer_start;
        while answer_cursor < answer_end {
            let record = read_record(packet, &mut answer_cursor, &mut owner)?;
            if record.record_class != DNS_CLASS_IN {
                continue;
            }
            if !same_name(&owner[..record.owner_length], &current[..current_length]) {
                continue;
            }
            let is_cname = record.record_type == DNS_TYPE_CNAME;
            if cname_start != 0 || (is_cname && owner_record_seen) {
                return Err(Error::InvalidCnameRecord);
            }
            owner_record_seen = true;
            if is_cname {
                cname_start = record.data_start;
                cname_end = record.data_end;
            } else if record.record_type == DNS_TYPE_A && address.is_none() {
                // The first full packet scan already validated every Answer A RDLENGTH.
                let bytes = &packet[record.data_start..record.data_end];
                address = Some([bytes[0], bytes[1], bytes[2], bytes[3]]);
            }
        }

        if cname_start != 0 {
            // Decode before the hop-limit check so malformed RDATA keeps priority.
            let next_length = cname_target(packet, cname_start, cname_end, &mut current)?;
            if visited_count > MAX_CNAME_HOPS {
                return Err(Error::CnameChainTooLong);
            }
            if name_seen(&visited, visited_count, &current[..next_length]) {
                return Err(Error::CnameLoop);
            }
            current_length = next_length;
            continue;
        }

        let address = address.ok_or(Error::NoARecord)?;
        let mut answer_cursor = answer_start;
        while answer_cursor < answer_end {
            let record = read_record(packet, &mut answer_cursor, &mut owner)?;
            if record.record_class != DNS_CLASS_IN || record.record_type != DNS_TYPE_CNAME {
                continue;
            }
            if !name_seen(&visited, visited_count, &owner[..record.owner_length]) {
                // Validate unrelated CNAME RDATA before rejecting its owner.
                let _ = cname_target(packet, record.data_start, record.data_end, &mut current)?;
                return Err(Error::UnrelatedCnameRecord);
            }
        }
        return Ok(address);
    }
}

#[inline(never)]
fn name_seen(
    names: &[[u8; MAX_DNS_WIRE_NAME_BYTES]; MAX_CNAME_HOPS + 1],
    count: usize,
    candidate: &[u8],
) -> bool {
    for index in 0..count {
        if same_name(&names[index][..candidate.len()], candidate) {
            return true;
        }
    }
    false
}

#[inline(never)]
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
    while label_start < name.len() {
        let mut label_end = label_start;
        while label_end < name.len() && name[label_end] != b'.' {
            let byte = name[label_end];
            if !byte.is_ascii_alphanumeric() && byte != b'-' {
                return Err(Error::InvalidName);
            }
            label_end += 1;
        }
        let label_length = label_end - label_start;
        if label_length == 0
            || label_length > 63
            || name[label_start] == b'-'
            || name[label_end - 1] == b'-'
        {
            return Err(Error::InvalidName);
        }
        output[output_cursor] = label_length as u8;
        output_cursor += 1;
        output[output_cursor..output_cursor + label_length]
            .copy_from_slice(&name[label_start..label_end]);
        output_cursor += label_length;
        label_start = label_end + 1;
    }
    output[output_cursor] = 0;
    output_cursor += 1;
    Ok(output_cursor)
}

fn decode_name(
    packet: &[u8],
    cursor: &mut usize,
    output: &mut [u8; MAX_DNS_WIRE_NAME_BYTES],
) -> Result<usize, Error> {
    decode_name_bounded(packet, cursor, output, packet.len())
}

#[inline(never)]
fn decode_name_bounded(
    packet: &[u8],
    cursor: &mut usize,
    output: &mut [u8; MAX_DNS_WIRE_NAME_BYTES],
    encoded_end: usize,
) -> Result<usize, Error> {
    if encoded_end > packet.len() || *cursor > encoded_end {
        return Err(Error::TruncatedName);
    }
    let mut position = *cursor;
    let mut resume_position = 0usize;
    let mut read_end = encoded_end;
    let mut written = 0usize;
    let mut pointer_hops = 0usize;
    loop {
        if position >= read_end {
            return Err(Error::TruncatedName);
        }
        // `read_end` is initialized from a checked `encoded_end` or packet length,
        // and compression resumes with `read_end == packet.len()`.
        let length = unsafe { *packet.get_unchecked(position) };
        if length & 0xc0 == 0xc0 {
            let second_position = position + 1;
            if second_position >= read_end {
                return Err(Error::TruncatedName);
            }
            let second = unsafe { *packet.get_unchecked(second_position) };
            let target = (((length & 0x3f) as usize) << 8) | second as usize;
            if target >= packet.len() {
                return Err(Error::InvalidCompression);
            }
            if resume_position == 0 {
                resume_position = position + 2;
                read_end = packet.len();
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
        position += 1;
        if length == 0 {
            if written >= output.len() {
                return Err(Error::TruncatedName);
            }
            output[written] = 0;
            written += 1;
            *cursor = if resume_position == 0 {
                position
            } else {
                resume_position
            };
            return Ok(written);
        }
        let label_length = length as usize;
        let label_end = position + label_length;
        if label_end > read_end {
            return Err(Error::TruncatedName);
        }
        // `position < label_end <= read_end <= packet.len()` is established above.
        let label = unsafe { packet.get_unchecked(position..label_end) };
        let output_end = written + 1 + label_length;
        if output_end >= output.len() {
            return Err(Error::TruncatedName);
        }
        output[written] = length;
        output[written + 1..output_end].copy_from_slice(label);
        written = output_end;
        position = label_end;
    }
}

#[inline(never)]
fn same_name(left: &[u8], right: &[u8]) -> bool {
    left.eq_ignore_ascii_case(right)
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

    fn wire_name(name: &[u8]) -> Vec<u8> {
        let mut output = [0u8; MAX_DNS_WIRE_NAME_BYTES];
        let length = encode_name(name, &mut output).unwrap();
        output[..length].to_vec()
    }

    fn rr(owner: Vec<u8>, record_type: u16, data: Vec<u8>) -> (Vec<u8>, u16, Vec<u8>) {
        (owner, record_type, data)
    }

    fn response_with_answers(
        name: &[u8],
        transaction_id: u16,
        answers: &[(Vec<u8>, u16, Vec<u8>)],
    ) -> Vec<u8> {
        let mut query = [0u8; MAX_DNS_PACKET_BYTES];
        let query_length = build_query(&mut query, transaction_id, name).unwrap();
        let mut packet = Vec::new();
        packet.extend_from_slice(&transaction_id.to_be_bytes());
        packet.extend_from_slice(&0x8180u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&0u16.to_be_bytes());
        packet.extend_from_slice(&query[DNS_HEADER_BYTES..query_length]);
        for (owner, record_type, data) in answers {
            packet.extend_from_slice(owner);
            packet.extend_from_slice(&record_type.to_be_bytes());
            packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
            packet.extend_from_slice(&60u32.to_be_bytes());
            packet.extend_from_slice(&(data.len() as u16).to_be_bytes());
            packet.extend_from_slice(data);
        }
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

    #[test]
    fn follows_case_insensitive_chains_through_the_four_hop_limit() {
        let one_hop = response_with_answers(
            b"alias.northstar.test",
            0x4e53,
            &[
                rr(
                    vec![0xc0, 0x0c],
                    DNS_TYPE_CNAME,
                    wire_name(b"Canonical.northstar.test"),
                ),
                rr(
                    wire_name(b"canonical.northstar.test"),
                    DNS_TYPE_A,
                    vec![203, 0, 113, 42],
                ),
            ],
        );
        assert_eq!(
            parse_response(&one_hop, 0x4e53, b"alias.northstar.test"),
            Ok([203, 0, 113, 42])
        );

        let out_of_order = response_with_answers(
            b"alias.northstar.test",
            0x4e53,
            &[
                rr(
                    wire_name(b"node1.northstar.test"),
                    DNS_TYPE_A,
                    vec![192, 0, 2, 21],
                ),
                rr(
                    wire_name(b"node0.northstar.test"),
                    DNS_TYPE_CNAME,
                    wire_name(b"node1.northstar.test"),
                ),
                rr(
                    vec![0xc0, 0x0c],
                    DNS_TYPE_CNAME,
                    wire_name(b"node0.northstar.test"),
                ),
            ],
        );
        assert_eq!(
            parse_response(&out_of_order, 0x4e53, b"alias.northstar.test"),
            Ok([192, 0, 2, 21])
        );

        let mut answers = Vec::new();
        let mut current = b"alias.northstar.test".to_vec();
        for index in 0..MAX_CNAME_HOPS {
            let target = format!("node{index}.northstar.test").into_bytes();
            let owner = if index == 0 {
                vec![0xc0, 0x0c]
            } else {
                wire_name(&current)
            };
            answers.push(rr(owner, DNS_TYPE_CNAME, wire_name(&target)));
            current = target;
        }
        answers.push(rr(wire_name(&current), DNS_TYPE_A, vec![198, 51, 100, 9]));
        let maximum = response_with_answers(b"alias.northstar.test", 0x4e53, &answers);
        assert_eq!(
            parse_response(&maximum, 0x4e53, b"alias.northstar.test"),
            Ok([198, 51, 100, 9])
        );
    }

    #[test]
    fn accepts_compressed_cname_rdata_only_when_its_encoded_bytes_fit() {
        let mut target = vec![9];
        target.extend_from_slice(b"canonical");
        target.extend_from_slice(&[0xc0, (12 + 1 + b"alias".len()) as u8]);
        let compressed = response_with_answers(
            b"alias.northstar.test",
            0x4e53,
            &[
                rr(vec![0xc0, 0x0c], DNS_TYPE_CNAME, target),
                rr(
                    wire_name(b"canonical.northstar.test"),
                    DNS_TYPE_A,
                    vec![192, 0, 2, 17],
                ),
            ],
        );
        assert_eq!(
            parse_response(&compressed, 0x4e53, b"alias.northstar.test"),
            Ok([192, 0, 2, 17])
        );

        let mut one_byte_pointer = response_with_answers(
            b"alias.northstar.test",
            0x4e53,
            &[rr(vec![0xc0, 0x0c], DNS_TYPE_CNAME, vec![0xc0])],
        );
        assert_eq!(
            parse_response(&one_byte_pointer, 0x4e53, b"alias.northstar.test"),
            Err(Error::InvalidCnameRecord)
        );
        one_byte_pointer = response_with_answers(
            b"alias.northstar.test",
            0x4e53,
            &[rr(
                vec![0xc0, 0x0c],
                DNS_TYPE_CNAME,
                [wire_name(b"canonical.northstar.test"), vec![0]].concat(),
            )],
        );
        assert_eq!(
            parse_response(&one_byte_pointer, 0x4e53, b"alias.northstar.test"),
            Err(Error::InvalidCnameRecord)
        );
    }

    #[test]
    fn rejects_cname_cycles_conflicts_unrelated_owners_and_missing_terminals() {
        let self_loop = response_with_answers(
            b"alias.northstar.test",
            0x4e53,
            &[rr(vec![0xc0, 0x0c], DNS_TYPE_CNAME, vec![0xc0, 0x0c])],
        );
        assert_eq!(
            parse_response(&self_loop, 0x4e53, b"alias.northstar.test"),
            Err(Error::CnameLoop)
        );

        let two_node_loop = response_with_answers(
            b"alias.northstar.test",
            0x4e53,
            &[
                rr(
                    vec![0xc0, 0x0c],
                    DNS_TYPE_CNAME,
                    wire_name(b"other.northstar.test"),
                ),
                rr(
                    wire_name(b"other.northstar.test"),
                    DNS_TYPE_CNAME,
                    wire_name(b"alias.northstar.test"),
                ),
            ],
        );
        assert_eq!(
            parse_response(&two_node_loop, 0x4e53, b"alias.northstar.test"),
            Err(Error::CnameLoop)
        );

        let mut too_many = Vec::new();
        let mut current = b"alias.northstar.test".to_vec();
        for index in 0..=MAX_CNAME_HOPS {
            let target = format!("node{index}.northstar.test").into_bytes();
            let owner = if index == 0 {
                vec![0xc0, 0x0c]
            } else {
                wire_name(&current)
            };
            too_many.push(rr(owner, DNS_TYPE_CNAME, wire_name(&target)));
            current = target;
        }
        too_many.push(rr(wire_name(&current), DNS_TYPE_A, vec![203, 0, 113, 7]));
        let too_many = response_with_answers(b"alias.northstar.test", 0x4e53, &too_many);
        assert_eq!(
            parse_response(&too_many, 0x4e53, b"alias.northstar.test"),
            Err(Error::CnameChainTooLong)
        );

        let duplicate = response_with_answers(
            b"alias.northstar.test",
            0x4e53,
            &[
                rr(
                    vec![0xc0, 0x0c],
                    DNS_TYPE_CNAME,
                    wire_name(b"canonical.northstar.test"),
                ),
                rr(
                    vec![0xc0, 0x0c],
                    DNS_TYPE_CNAME,
                    wire_name(b"canonical.northstar.test"),
                ),
            ],
        );
        assert_eq!(
            parse_response(&duplicate, 0x4e53, b"alias.northstar.test"),
            Err(Error::InvalidCnameRecord)
        );

        let conflicting_a = response_with_answers(
            b"alias.northstar.test",
            0x4e53,
            &[
                rr(
                    vec![0xc0, 0x0c],
                    DNS_TYPE_CNAME,
                    wire_name(b"canonical.northstar.test"),
                ),
                rr(vec![0xc0, 0x0c], DNS_TYPE_A, vec![203, 0, 113, 8]),
                rr(
                    wire_name(b"canonical.northstar.test"),
                    DNS_TYPE_A,
                    vec![203, 0, 113, 9],
                ),
            ],
        );
        assert_eq!(
            parse_response(&conflicting_a, 0x4e53, b"alias.northstar.test"),
            Err(Error::InvalidCnameRecord)
        );

        let wrong_terminal = response_with_answers(
            b"alias.northstar.test",
            0x4e53,
            &[
                rr(
                    vec![0xc0, 0x0c],
                    DNS_TYPE_CNAME,
                    wire_name(b"canonical.northstar.test"),
                ),
                rr(
                    wire_name(b"other.northstar.test"),
                    DNS_TYPE_A,
                    vec![203, 0, 113, 10],
                ),
            ],
        );
        assert_eq!(
            parse_response(&wrong_terminal, 0x4e53, b"alias.northstar.test"),
            Err(Error::NoARecord)
        );

        let unrelated = response_with_answers(
            b"alias.northstar.test",
            0x4e53,
            &[
                rr(vec![0xc0, 0x0c], DNS_TYPE_A, vec![203, 0, 113, 11]),
                rr(
                    wire_name(b"orphan.northstar.test"),
                    DNS_TYPE_CNAME,
                    wire_name(b"canonical.northstar.test"),
                ),
            ],
        );
        assert_eq!(
            parse_response(&unrelated, 0x4e53, b"alias.northstar.test"),
            Err(Error::UnrelatedCnameRecord)
        );
    }

    #[test]
    fn ignores_non_answer_alias_data_and_never_returns_before_validating_the_packet_tail() {
        let mut authority_only = response_with_answers(
            b"alias.northstar.test",
            0x4e53,
            &[
                rr(
                    vec![0xc0, 0x0c],
                    DNS_TYPE_CNAME,
                    wire_name(b"canonical.northstar.test"),
                ),
                rr(
                    wire_name(b"canonical.northstar.test"),
                    DNS_TYPE_A,
                    vec![203, 0, 113, 12],
                ),
            ],
        );
        authority_only[6..8].copy_from_slice(&0u16.to_be_bytes());
        authority_only[8..10].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(
            parse_response(&authority_only, 0x4e53, b"alias.northstar.test"),
            Err(Error::NoARecord)
        );

        let mut malformed_tail = response(b"northstar.test", 0x4e53, [203, 0, 113, 13]);
        malformed_tail[6..8].copy_from_slice(&2u16.to_be_bytes());
        malformed_tail.push(0xc0);
        assert!(parse_response(&malformed_tail, 0x4e53, b"northstar.test").is_err());
    }
}
