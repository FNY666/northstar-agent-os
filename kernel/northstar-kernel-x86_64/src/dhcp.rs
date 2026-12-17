//! Bounded DHCPv4 wire format helpers. No heap, sockets, or user pointers.

pub const BOOTP_FIXED_BYTES: usize = 236;
pub const DHCP_COOKIE_BYTES: usize = 4;
pub const DHCP_OPTIONS_OFFSET: usize = BOOTP_FIXED_BYTES + DHCP_COOKIE_BYTES;
pub const DHCP_PACKET_BYTES: usize = 300;
pub const DHCP_SERVER_PORT: u16 = 67;
pub const DHCP_CLIENT_PORT: u16 = 68;
const COOKIE: [u8; 4] = [99, 130, 83, 99];
const OPTION_PAD: u8 = 0;
const OPTION_END: u8 = 255;
const OPTION_SUBNET_MASK: u8 = 1;
const OPTION_ROUTER: u8 = 3;
const OPTION_DNS_SERVERS: u8 = 6;
const OPTION_LEASE_TIME: u8 = 51;
const OPTION_MESSAGE_TYPE: u8 = 53;
const OPTION_SERVER_IDENTIFIER: u8 = 54;
const OPTION_PARAMETER_REQUEST_LIST: u8 = 55;
const OPTION_MAX_MESSAGE_SIZE: u8 = 57;
const OPTION_REQUESTED_ADDRESS: u8 = 50;
const OPTION_CLIENT_IDENTIFIER: u8 = 61;
const OPTION_RENEWAL_TIME: u8 = 58;
const OPTION_REBINDING_TIME: u8 = 59;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageType {
    Offer,
    Ack,
    Nak,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    BufferTooSmall,
    PacketTooShort,
    PacketTooLarge,
    InvalidOpcode,
    InvalidHardware,
    TransactionMismatch,
    HardwareAddressMismatch,
    InvalidCookie,
    TruncatedOption,
    MissingEnd,
    NonzeroTrailingData,
    DuplicateOption,
    InvalidMessageType,
    InvalidOptionLength,
    MissingMessageType,
}

impl Error {
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::BufferTooSmall => b"buffer_too_small",
            Self::PacketTooShort => b"packet_too_short",
            Self::PacketTooLarge => b"packet_too_large",
            Self::InvalidOpcode => b"invalid_opcode",
            Self::InvalidHardware => b"invalid_hardware",
            Self::TransactionMismatch => b"transaction_mismatch",
            Self::HardwareAddressMismatch => b"hardware_address_mismatch",
            Self::InvalidCookie => b"invalid_cookie",
            Self::TruncatedOption => b"truncated_option",
            Self::MissingEnd => b"missing_end_option",
            Self::NonzeroTrailingData => b"nonzero_trailing_data",
            Self::DuplicateOption => b"duplicate_option",
            Self::InvalidMessageType => b"invalid_message_type",
            Self::InvalidOptionLength => b"invalid_option_length",
            Self::MissingMessageType => b"missing_message_type",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reply {
    pub message_type: MessageType,
    pub transaction_id: u32,
    pub client_mac: [u8; 6],
    pub offered_address: [u8; 4],
    pub server_identifier: Option<[u8; 4]>,
    pub subnet_mask: Option<[u8; 4]>,
    pub router: Option<[u8; 4]>,
    pub dns_server: Option<[u8; 4]>,
    pub lease_seconds: Option<u32>,
    pub renewal_seconds: Option<u32>,
    pub rebinding_seconds: Option<u32>,
}

/// Build a client BOOTP/DHCP Discover packet into exactly 300 bytes.
pub fn build_discover(
    output: &mut [u8],
    transaction_id: u32,
    client_mac: [u8; 6],
) -> Result<usize, Error> {
    build_request_base(output, transaction_id, client_mac, true)?;
    let mut cursor = DHCP_OPTIONS_OFFSET;
    push_option(output, &mut cursor, OPTION_MESSAGE_TYPE, &[1])?;
    let mut client_id = [0u8; 7];
    client_id[0] = 1; // Ethernet hardware type.
    client_id[1..].copy_from_slice(&client_mac);
    push_option(output, &mut cursor, OPTION_CLIENT_IDENTIFIER, &client_id)?;
    push_option(
        output,
        &mut cursor,
        OPTION_PARAMETER_REQUEST_LIST,
        &[
            OPTION_SUBNET_MASK,
            OPTION_ROUTER,
            OPTION_DNS_SERVERS,
            OPTION_LEASE_TIME,
            OPTION_SERVER_IDENTIFIER,
            OPTION_RENEWAL_TIME,
            OPTION_REBINDING_TIME,
        ],
    )?;
    push_option(
        output,
        &mut cursor,
        OPTION_MAX_MESSAGE_SIZE,
        &576u16.to_be_bytes(),
    )?;
    finish_options(output, cursor)
}

/// Build a client BOOTP/DHCP Request for one validated Offer.
pub fn build_request(
    output: &mut [u8],
    transaction_id: u32,
    client_mac: [u8; 6],
    requested_address: [u8; 4],
    server_identifier: [u8; 4],
) -> Result<usize, Error> {
    build_request_base(output, transaction_id, client_mac, true)?;
    let mut cursor = DHCP_OPTIONS_OFFSET;
    push_option(output, &mut cursor, OPTION_MESSAGE_TYPE, &[3])?;
    let mut client_id = [0u8; 7];
    client_id[0] = 1;
    client_id[1..].copy_from_slice(&client_mac);
    push_option(output, &mut cursor, OPTION_CLIENT_IDENTIFIER, &client_id)?;
    push_option(
        output,
        &mut cursor,
        OPTION_REQUESTED_ADDRESS,
        &requested_address,
    )?;
    push_option(
        output,
        &mut cursor,
        OPTION_SERVER_IDENTIFIER,
        &server_identifier,
    )?;
    push_option(
        output,
        &mut cursor,
        OPTION_PARAMETER_REQUEST_LIST,
        &[
            OPTION_SUBNET_MASK,
            OPTION_ROUTER,
            OPTION_DNS_SERVERS,
            OPTION_LEASE_TIME,
            OPTION_SERVER_IDENTIFIER,
            OPTION_RENEWAL_TIME,
            OPTION_REBINDING_TIME,
        ],
    )?;
    push_option(
        output,
        &mut cursor,
        OPTION_MAX_MESSAGE_SIZE,
        &576u16.to_be_bytes(),
    )?;
    finish_options(output, cursor)
}

/// Build a DHCPREQUEST for an already-configured lease.
///
/// Renewal uses `broadcast = false` and is sent by the IP/UDP layer directly to
/// the current server. Rebinding uses `broadcast = true`; both set ciaddr and
/// deliberately omit requested-address and server-identifier options.
pub fn build_lease_request(
    output: &mut [u8],
    transaction_id: u32,
    client_mac: [u8; 6],
    client_address: [u8; 4],
    broadcast: bool,
) -> Result<usize, Error> {
    build_request_base(output, transaction_id, client_mac, broadcast)?;
    output[12..16].copy_from_slice(&client_address);
    let mut cursor = DHCP_OPTIONS_OFFSET;
    push_option(output, &mut cursor, OPTION_MESSAGE_TYPE, &[3])?;
    let mut client_id = [0u8; 7];
    client_id[0] = 1;
    client_id[1..].copy_from_slice(&client_mac);
    push_option(output, &mut cursor, OPTION_CLIENT_IDENTIFIER, &client_id)?;
    push_option(
        output,
        &mut cursor,
        OPTION_PARAMETER_REQUEST_LIST,
        &[
            OPTION_SUBNET_MASK,
            OPTION_ROUTER,
            OPTION_DNS_SERVERS,
            OPTION_LEASE_TIME,
            OPTION_SERVER_IDENTIFIER,
            OPTION_RENEWAL_TIME,
            OPTION_REBINDING_TIME,
        ],
    )?;
    push_option(
        output,
        &mut cursor,
        OPTION_MAX_MESSAGE_SIZE,
        &576u16.to_be_bytes(),
    )?;
    finish_options(output, cursor)
}

fn build_request_base(
    output: &mut [u8],
    transaction_id: u32,
    client_mac: [u8; 6],
    broadcast: bool,
) -> Result<(), Error> {
    if output.len() < DHCP_PACKET_BYTES {
        return Err(Error::BufferTooSmall);
    }
    output[..DHCP_PACKET_BYTES].fill(0);
    output[0] = 1; // BOOTREQUEST.
    output[1] = 1; // Ethernet.
    output[2] = 6; // MAC length.
    output[4..8].copy_from_slice(&transaction_id.to_be_bytes());
    if broadcast {
        output[10..12].copy_from_slice(&0x8000u16.to_be_bytes());
    }
    output[28..34].copy_from_slice(&client_mac);
    output[BOOTP_FIXED_BYTES..DHCP_OPTIONS_OFFSET].copy_from_slice(&COOKIE);
    Ok(())
}

fn push_option(output: &mut [u8], cursor: &mut usize, code: u8, value: &[u8]) -> Result<(), Error> {
    if value.len() > u8::MAX as usize {
        return Err(Error::InvalidOptionLength);
    }
    let end = cursor
        .checked_add(2)
        .and_then(|position| position.checked_add(value.len()))
        .ok_or(Error::BufferTooSmall)?;
    if end >= DHCP_PACKET_BYTES || end >= output.len() {
        return Err(Error::BufferTooSmall);
    }
    output[*cursor] = code;
    output[*cursor + 1] = value.len() as u8;
    output[*cursor + 2..end].copy_from_slice(value);
    *cursor = end;
    Ok(())
}

fn finish_options(output: &mut [u8], cursor: usize) -> Result<usize, Error> {
    if cursor >= DHCP_PACKET_BYTES || cursor >= output.len() {
        return Err(Error::BufferTooSmall);
    }
    output[cursor] = OPTION_END;
    Ok(DHCP_PACKET_BYTES)
}

/// Parse one server DHCP reply, including transaction and client hardware identity.
/// Unknown options are ignored only after their complete TLV bounds are validated.
pub fn parse_reply(
    packet: &[u8],
    expected_transaction_id: u32,
    expected_client_mac: [u8; 6],
) -> Result<Reply, Error> {
    if packet.len() < DHCP_OPTIONS_OFFSET {
        return Err(Error::PacketTooShort);
    }
    if packet.len() > 576 {
        return Err(Error::PacketTooLarge);
    }
    if packet[0] != 2 {
        return Err(Error::InvalidOpcode);
    }
    if packet[1] != 1 || packet[2] != 6 {
        return Err(Error::InvalidHardware);
    }
    let transaction_id = u32::from_be_bytes(packet[4..8].try_into().unwrap());
    if transaction_id != expected_transaction_id {
        return Err(Error::TransactionMismatch);
    }
    if packet[28..34] != expected_client_mac {
        return Err(Error::HardwareAddressMismatch);
    }
    if packet[BOOTP_FIXED_BYTES..DHCP_OPTIONS_OFFSET] != COOKIE {
        return Err(Error::InvalidCookie);
    }
    let offered_address: [u8; 4] = packet[16..20].try_into().unwrap();
    let mut seen = [false; 256];
    let mut message_type = None;
    let mut server_identifier = None;
    let mut subnet_mask = None;
    let mut router = None;
    let mut dns_server = None;
    let mut lease_seconds = None;
    let mut renewal_seconds = None;
    let mut rebinding_seconds = None;
    let mut cursor = DHCP_OPTIONS_OFFSET;
    let mut ended = false;
    while cursor < packet.len() {
        let code = packet[cursor];
        cursor += 1;
        if code == OPTION_PAD {
            continue;
        }
        if code == OPTION_END {
            ended = true;
            if packet[cursor..].iter().any(|byte| *byte != 0) {
                return Err(Error::NonzeroTrailingData);
            }
            break;
        }
        let Some(&length_byte) = packet.get(cursor) else {
            return Err(Error::TruncatedOption);
        };
        cursor += 1;
        let length = length_byte as usize;
        let end = cursor.checked_add(length).ok_or(Error::TruncatedOption)?;
        let Some(value) = packet.get(cursor..end) else {
            return Err(Error::TruncatedOption);
        };
        if seen[code as usize] {
            return Err(Error::DuplicateOption);
        }
        seen[code as usize] = true;
        match code {
            OPTION_MESSAGE_TYPE => {
                if length != 1 {
                    return Err(Error::InvalidOptionLength);
                }
                message_type = Some(match value[0] {
                    2 => MessageType::Offer,
                    5 => MessageType::Ack,
                    6 => MessageType::Nak,
                    _ => return Err(Error::InvalidMessageType),
                });
            }
            OPTION_SERVER_IDENTIFIER => {
                if length != 4 {
                    return Err(Error::InvalidOptionLength);
                }
                server_identifier = Some(value.try_into().unwrap());
            }
            OPTION_SUBNET_MASK => {
                if length != 4 {
                    return Err(Error::InvalidOptionLength);
                }
                subnet_mask = Some(value.try_into().unwrap());
            }
            OPTION_ROUTER => {
                if length < 4 || length % 4 != 0 {
                    return Err(Error::InvalidOptionLength);
                }
                router = Some(value[..4].try_into().unwrap());
            }
            OPTION_DNS_SERVERS => {
                if length < 4 || length % 4 != 0 {
                    return Err(Error::InvalidOptionLength);
                }
                dns_server = Some(value[..4].try_into().unwrap());
            }
            OPTION_LEASE_TIME => {
                if length != 4 {
                    return Err(Error::InvalidOptionLength);
                }
                lease_seconds = Some(u32::from_be_bytes(value.try_into().unwrap()));
            }
            OPTION_RENEWAL_TIME => {
                if length != 4 {
                    return Err(Error::InvalidOptionLength);
                }
                renewal_seconds = Some(u32::from_be_bytes(value.try_into().unwrap()));
            }
            OPTION_REBINDING_TIME => {
                if length != 4 {
                    return Err(Error::InvalidOptionLength);
                }
                rebinding_seconds = Some(u32::from_be_bytes(value.try_into().unwrap()));
            }
            _ => {}
        }
        cursor = end;
    }
    if !ended {
        return Err(Error::MissingEnd);
    }
    let message_type = message_type.ok_or(Error::MissingMessageType)?;
    Ok(Reply {
        message_type,
        transaction_id,
        client_mac: expected_client_mac,
        offered_address,
        server_identifier,
        subnet_mask,
        router,
        dns_server,
        lease_seconds,
        renewal_seconds,
        rebinding_seconds,
    })
}

/// True only for a conventional contiguous DHCP subnet mask with usable hosts.
pub fn is_usable_subnet_mask(mask: [u8; 4]) -> bool {
    let value = u32::from_be_bytes(mask);
    (1..=30).contains(&value.count_ones()) && (value | value.wrapping_sub(1)) == u32::MAX
}

/// Reject unspecified, broadcast, loopback, and multicast addresses.
pub fn is_unicast_ipv4(address: [u8; 4]) -> bool {
    address != [0; 4]
        && address != [255; 4]
        && address[0] != 0
        && address[0] != 127
        && !(224..=255).contains(&address[0])
}
