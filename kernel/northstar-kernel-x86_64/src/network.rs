//! Allocation-free Ethernet, ARP, IPv4, ICMP echo, and UDP helpers with bounded state.

#[allow(unused_imports)]
pub use crate::ipv4_fragment::{
    send_fragmented_ethernet_frame, Ipv4Fragmenter, Ipv4Reassembler, Ipv4ReassemblyDropReason,
    Ipv4ReassemblyOutcome, Ipv4TransmitError, IPV4_REASSEMBLY_CONTEXT_CAPACITY,
    IPV4_REASSEMBLY_TIMEOUT_TICKS,
};

use core::cell::Cell;

pub const ETHERNET_HEADER_BYTES: usize = 14;
pub const ETHERNET_MTU: usize = 1500;
/// Header plus MTU, excluding the FCS inserted/stripped by the e1000 device.
pub const MAX_ETHERNET_FRAME_BYTES: usize = ETHERNET_HEADER_BYTES + ETHERNET_MTU;
/// Largest IPv4 datagram representable by the 16-bit Total Length field.
pub const MAX_IPV4_DATAGRAM_BYTES: usize = u16::MAX as usize;
/// Capacity for a synthetic Ethernet frame carrying a reassembled datagram.
pub const MAX_IPV4_ETHERNET_FRAME_BYTES: usize = ETHERNET_HEADER_BYTES + MAX_IPV4_DATAGRAM_BYTES;
pub const MIN_ETHERNET_FRAME_BYTES: usize = 60;
pub const ETHERNET_TYPE_IPV4: u16 = 0x0800;
pub const ETHERNET_TYPE_ARP: u16 = 0x0806;
pub const IPV4_HEADER_BYTES: usize = 20;
pub const ICMP_HEADER_BYTES: usize = 8;
pub const UDP_HEADER_BYTES: usize = 8;
pub const MAX_UDP_PAYLOAD_BYTES: usize =
    MAX_IPV4_DATAGRAM_BYTES - IPV4_HEADER_BYTES - UDP_HEADER_BYTES;
pub const ARP_PACKET_BYTES: usize = 28;
pub const ARP_CACHE_CAPACITY: usize = 8;
// Leave headroom for an RFC 6928 IW10 TCP burst and concurrent control frames.
pub const E1000_RING_DESCRIPTORS: usize = 64;
pub const BROADCAST_MAC: [u8; 6] = [0xff; 6];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameError {
    TruncatedHeader,
    Oversize,
    DestinationBufferTooSmall,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EthernetHeader {
    pub destination: [u8; 6],
    pub source: [u8; 6],
    pub ether_type: u16,
}

/// Validate an Ethernet frame without its FCS and decode its fixed 14-byte header.
pub fn parse_ethernet_header(frame: &[u8]) -> Result<EthernetHeader, FrameError> {
    if frame.len() < ETHERNET_HEADER_BYTES {
        return Err(FrameError::TruncatedHeader);
    }
    if frame.len() > MAX_ETHERNET_FRAME_BYTES {
        return Err(FrameError::Oversize);
    }
    let mut destination = [0u8; 6];
    let mut source = [0u8; 6];
    destination.copy_from_slice(&frame[..6]);
    source.copy_from_slice(&frame[6..12]);
    Ok(EthernetHeader {
        destination,
        source,
        ether_type: u16::from_be_bytes([frame[12], frame[13]]),
    })
}

/// Parse a physical frame or a kernel-synthesized reassembled IPv4 frame.
/// Hardware ingress must continue to use `parse_ethernet_header`.
pub fn parse_ethernet_header_reassembled(frame: &[u8]) -> Result<EthernetHeader, FrameError> {
    if frame.len() < ETHERNET_HEADER_BYTES {
        return Err(FrameError::TruncatedHeader);
    }
    if frame.len() > MAX_IPV4_ETHERNET_FRAME_BYTES {
        return Err(FrameError::Oversize);
    }
    let mut destination = [0u8; 6];
    let mut source = [0u8; 6];
    destination.copy_from_slice(&frame[..6]);
    source.copy_from_slice(&frame[6..12]);
    Ok(EthernetHeader {
        destination,
        source,
        ether_type: u16::from_be_bytes([frame[12], frame[13]]),
    })
}

#[cfg(any(test, northstar_e1000_test))]
/// Copy a validated frame into a caller-provided bounded buffer.
pub fn copy_ethernet_frame(frame: &[u8], output: &mut [u8]) -> Result<usize, FrameError> {
    parse_ethernet_header(frame)?;
    if output.len() < frame.len() {
        return Err(FrameError::DestinationBufferTooSmall);
    }
    output[..frame.len()].copy_from_slice(frame);
    Ok(frame.len())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolError {
    Ethernet(FrameError),
    ArpTruncated,
    ArpUnsupportedHardware,
    ArpUnsupportedProtocol,
    ArpInvalidAddressLengths,
    ArpUnsupportedOperation,
    ArpInvalidSourceMac,
    ArpInvalidSourceIp,
    Ipv4Truncated,
    Ipv4InvalidVersion,
    Ipv4InvalidHeaderLength,
    Ipv4InvalidTotalLength,
    Ipv4HeaderChecksum,
    Ipv4FragmentsUnsupported,
    Ipv4FragmentInvalid,
    Ipv4FragmentationNeeded,
    Ipv4InvalidOptions,
    IcmpTruncated,
    IcmpChecksum,
    UdpTruncated,
    UdpInvalidLength,
    UdpChecksum,
    OutputBufferTooSmall,
    ArpCacheMiss,
    NetworkUnreachable,
    PayloadTooLarge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArpPacket {
    pub operation: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: [u8; 4],
    pub target_mac: [u8; 6],
    pub target_ip: [u8; 4],
}

pub fn parse_arp_packet(bytes: &[u8]) -> Result<ArpPacket, ProtocolError> {
    if bytes.len() < ARP_PACKET_BYTES {
        return Err(ProtocolError::ArpTruncated);
    }
    if u16::from_be_bytes([bytes[0], bytes[1]]) != 1 {
        return Err(ProtocolError::ArpUnsupportedHardware);
    }
    if u16::from_be_bytes([bytes[2], bytes[3]]) != ETHERNET_TYPE_IPV4 {
        return Err(ProtocolError::ArpUnsupportedProtocol);
    }
    if bytes[4] != 6 || bytes[5] != 4 {
        return Err(ProtocolError::ArpInvalidAddressLengths);
    }
    let operation = u16::from_be_bytes([bytes[6], bytes[7]]);
    if operation != 1 && operation != 2 {
        return Err(ProtocolError::ArpUnsupportedOperation);
    }
    let mut sender_mac = [0u8; 6];
    let mut sender_ip = [0u8; 4];
    let mut target_mac = [0u8; 6];
    let mut target_ip = [0u8; 4];
    sender_mac.copy_from_slice(&bytes[8..14]);
    sender_ip.copy_from_slice(&bytes[14..18]);
    target_mac.copy_from_slice(&bytes[18..24]);
    target_ip.copy_from_slice(&bytes[24..28]);
    Ok(ArpPacket {
        operation,
        sender_mac,
        sender_ip,
        target_mac,
        target_ip,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4Packet<'a> {
    pub source: [u8; 4],
    pub destination: [u8; 4],
    pub protocol: u8,
    pub ttl: u8,
    pub identification: u16,
    pub payload: &'a [u8],
}

/// Parse an IPv4 packet, validating header, bounds, checksum and unsupported fragments.
/// Ethernet padding after `total_length` is deliberately excluded from `payload`.
pub fn parse_ipv4_packet(bytes: &[u8]) -> Result<Ipv4Packet<'_>, ProtocolError> {
    if bytes.len() < IPV4_HEADER_BYTES {
        return Err(ProtocolError::Ipv4Truncated);
    }
    if bytes[0] >> 4 != 4 {
        return Err(ProtocolError::Ipv4InvalidVersion);
    }
    let header_length = ((bytes[0] & 0x0f) as usize) * 4;
    if header_length < IPV4_HEADER_BYTES || header_length > 60 {
        return Err(ProtocolError::Ipv4InvalidHeaderLength);
    }
    if bytes.len() < header_length {
        return Err(ProtocolError::Ipv4Truncated);
    }
    let total_length = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    if total_length < header_length
        || total_length > bytes.len()
        || total_length > MAX_IPV4_DATAGRAM_BYTES
    {
        return Err(ProtocolError::Ipv4InvalidTotalLength);
    }
    if internet_checksum(&bytes[..header_length]) != 0 {
        return Err(ProtocolError::Ipv4HeaderChecksum);
    }
    let flags_and_offset = u16::from_be_bytes([bytes[6], bytes[7]]);
    // Reassembly runs before this parser; MF and nonzero offsets are invalid here.
    if flags_and_offset & 0x8000 != 0
        || flags_and_offset & 0x2000 != 0
        || flags_and_offset & 0x1fff != 0
    {
        return Err(ProtocolError::Ipv4FragmentsUnsupported);
    }
    let mut source = [0u8; 4];
    let mut destination = [0u8; 4];
    source.copy_from_slice(&bytes[12..16]);
    destination.copy_from_slice(&bytes[16..20]);
    Ok(Ipv4Packet {
        source,
        destination,
        protocol: bytes[9],
        ttl: bytes[8],
        identification: u16::from_be_bytes([bytes[4], bytes[5]]),
        payload: &bytes[header_length..total_length],
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IcmpPacket<'a> {
    pub kind: u8,
    pub code: u8,
    pub identifier: u16,
    pub sequence: u16,
    pub payload: &'a [u8],
}

/// Parse an ICMP message and validate its checksum, including the entire bounded payload.
pub fn parse_icmp_packet(bytes: &[u8]) -> Result<IcmpPacket<'_>, ProtocolError> {
    if bytes.len() < ICMP_HEADER_BYTES {
        return Err(ProtocolError::IcmpTruncated);
    }
    if internet_checksum(bytes) != 0 {
        return Err(ProtocolError::IcmpChecksum);
    }
    Ok(IcmpPacket {
        kind: bytes[0],
        code: bytes[1],
        identifier: u16::from_be_bytes([bytes[4], bytes[5]]),
        sequence: u16::from_be_bytes([bytes[6], bytes[7]]),
        payload: &bytes[ICMP_HEADER_BYTES..],
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdpPacket<'a> {
    pub source_port: u16,
    pub destination_port: u16,
    pub payload: &'a [u8],
}

/// Parse one IPv4 UDP segment. A zero checksum is valid for IPv4 UDP.
pub fn parse_udp_packet(
    source: [u8; 4],
    destination: [u8; 4],
    bytes: &[u8],
) -> Result<UdpPacket<'_>, ProtocolError> {
    if bytes.len() < UDP_HEADER_BYTES {
        return Err(ProtocolError::UdpTruncated);
    }
    let length = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    if length < UDP_HEADER_BYTES
        || length != bytes.len()
        || length > MAX_IPV4_DATAGRAM_BYTES - IPV4_HEADER_BYTES
    {
        return Err(ProtocolError::UdpInvalidLength);
    }
    let checksum = u16::from_be_bytes([bytes[6], bytes[7]]);
    if checksum != 0 && udp_checksum(source, destination, bytes) != 0 {
        return Err(ProtocolError::UdpChecksum);
    }
    Ok(UdpPacket {
        source_port: u16::from_be_bytes([bytes[0], bytes[1]]),
        destination_port: u16::from_be_bytes([bytes[2], bytes[3]]),
        payload: &bytes[UDP_HEADER_BYTES..],
    })
}

/// Compute the IPv4 UDP checksum over its pseudo-header and complete segment.
pub fn udp_checksum(source: [u8; 4], destination: [u8; 4], segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in source.chunks_exact(2).chain(destination.chunks_exact(2)) {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    sum += 17;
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

/// Return the Internet checksum (one's-complement sum) for IPv4/ICMP data.
pub fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = bytes.chunks_exact(2);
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameKind {
    Ignored,
    ArpRequest,
    ArpReply,
    IcmpEchoRequest,
    IcmpEchoReply,
    UdpDatagram,
    DhcpDatagram,
    TcpSegment,
    UnsupportedIpv4Protocol,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessOutcome {
    pub kind: FrameKind,
    pub response_len: Option<usize>,
}

impl ProcessOutcome {
    const fn ignored() -> Self {
        Self {
            kind: FrameKind::Ignored,
            response_len: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ArpEntry {
    ip: [u8; 4],
    mac: [u8; 6],
}

/// A fixed-size neighbor cache. New entries replace a slot in round-robin order.
pub struct ArpCache {
    entries: [Option<ArpEntry>; ARP_CACHE_CAPACITY],
    next_replace: usize,
}

impl ArpCache {
    pub const fn new() -> Self {
        Self {
            entries: [None; ARP_CACHE_CAPACITY],
            next_replace: 0,
        }
    }

    pub fn lookup(&self, ip: [u8; 4]) -> Option<[u8; 6]> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| entry.ip == ip)
            .map(|entry| entry.mac)
    }

    fn insert(&mut self, ip: [u8; 4], mac: [u8; 6]) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|entry| entry.ip == ip)
        {
            entry.mac = mac;
            return;
        }
        if let Some(slot) = self.entries.iter_mut().find(|entry| entry.is_none()) {
            *slot = Some(ArpEntry { ip, mac });
            return;
        }
        self.entries[self.next_replace] = Some(ArpEntry { ip, mac });
        self.next_replace = (self.next_replace + 1) % ARP_CACHE_CAPACITY;
    }

    pub fn len(&self) -> usize {
        self.entries.iter().filter(|entry| entry.is_some()).count()
    }

    pub const fn capacity(&self) -> usize {
        ARP_CACHE_CAPACITY
    }
}

impl Default for ArpCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Minimal static-address host: ARP learning/reply, IPv4 ingress/egress, and ICMP echo.
pub struct NetworkStack {
    local_mac: [u8; 6],
    local_ip: [u8; 4],
    netmask: [u8; 4],
    broadcast_ip: [u8; 4],
    gateway: Option<[u8; 4]>,
    arp: ArpCache,
    next_ipv4_identification: Cell<u16>,
}

impl NetworkStack {
    pub const fn new(local_mac: [u8; 6], local_ip: [u8; 4]) -> Self {
        Self {
            local_mac,
            local_ip,
            netmask: [255, 255, 255, 0],
            broadcast_ip: [local_ip[0], local_ip[1], local_ip[2], 255],
            gateway: None,
            arp: ArpCache::new(),
            next_ipv4_identification: Cell::new(1),
        }
    }

    fn allocate_ipv4_identification(&self) -> u16 {
        let identification = self.next_ipv4_identification.get();
        self.next_ipv4_identification
            .set(identification.wrapping_add(1));
        identification
    }

    pub const fn local_mac(&self) -> [u8; 6] {
        self.local_mac
    }

    pub const fn local_ip(&self) -> [u8; 4] {
        self.local_ip
    }

    pub const fn netmask(&self) -> [u8; 4] {
        self.netmask
    }

    pub const fn broadcast_ip(&self) -> [u8; 4] {
        self.broadcast_ip
    }

    pub const fn gateway(&self) -> Option<[u8; 4]> {
        self.gateway
    }

    /// Install one already-validated IPv4 lease and invalidate neighbors from the old link.
    pub fn configure_ipv4(&mut self, address: [u8; 4], netmask: [u8; 4], gateway: Option<[u8; 4]>) {
        self.local_ip = address;
        self.netmask = netmask;
        self.broadcast_ip = subnet_broadcast(address, netmask);
        self.gateway = gateway;
        self.arp = ArpCache::new();
    }

    /// Withdraw all address, route, and neighbor state after a DHCP lease expires.
    pub fn clear_ipv4(&mut self) {
        self.local_ip = [0; 4];
        self.netmask = [0; 4];
        self.broadcast_ip = [255; 4];
        self.gateway = None;
        self.arp = ArpCache::new();
    }

    /// Whether `target` is a usable unicast neighbor on the configured subnet.
    pub fn is_on_link_unicast(&self, target: [u8; 4]) -> bool {
        self.local_ip != [0; 4]
            && is_unicast_ipv4(target)
            && target != self.local_ip
            && (ipv4_as_u32(target) & ipv4_as_u32(self.netmask))
                == (ipv4_as_u32(self.local_ip) & ipv4_as_u32(self.netmask))
            && target != subnet_network(self.local_ip, self.netmask)
            && target != self.broadcast_ip
    }

    /// Resolve a destination through the connected subnet or the single DHCP default gateway.
    /// The returned address is the ARP next hop; packet builders retain `target` as the IP destination.
    pub fn route_next_hop(&self, target: [u8; 4]) -> Result<[u8; 4], ProtocolError> {
        if self.local_ip == [0; 4]
            || !is_unicast_ipv4(target)
            || target == self.local_ip
            || target == subnet_network(self.local_ip, self.netmask)
            || target == self.broadcast_ip
            || is_subnet_directed_broadcast(target, self.netmask)
        {
            return Err(ProtocolError::NetworkUnreachable);
        }
        if self.is_on_link_unicast(target) {
            return Ok(target);
        }
        match self.gateway {
            Some(gateway) if self.is_on_link_unicast(gateway) => Ok(gateway),
            _ => Err(ProtocolError::NetworkUnreachable),
        }
    }

    pub fn arp_lookup(&self, ip: [u8; 4]) -> Option<[u8; 6]> {
        self.arp.lookup(ip)
    }

    pub fn arp_cache_len(&self) -> usize {
        self.arp.len()
    }

    pub const fn arp_cache_capacity(&self) -> usize {
        self.arp.capacity()
    }

    /// Create a broadcast ARP request in a bounded, minimum-size Ethernet frame.
    pub fn build_arp_request(
        &self,
        target_ip: [u8; 4],
        output: &mut [u8],
    ) -> Result<usize, ProtocolError> {
        let length = padded_frame_length(ETHERNET_HEADER_BYTES + ARP_PACKET_BYTES);
        if output.len() < length {
            return Err(ProtocolError::OutputBufferTooSmall);
        }
        output[..length].fill(0);
        write_ethernet_header(output, BROADCAST_MAC, self.local_mac, ETHERNET_TYPE_ARP);
        write_arp_payload(
            &mut output[ETHERNET_HEADER_BYTES..],
            1,
            self.local_mac,
            self.local_ip,
            [0; 6],
            target_ip,
        );
        Ok(length)
    }

    /// Build an IPv4 ICMP echo request to a resolved same-link neighbor.
    pub fn build_echo_request(
        &self,
        target_ip: [u8; 4],
        identifier: u16,
        sequence: u16,
        payload: &[u8],
        output: &mut [u8],
    ) -> Result<usize, ProtocolError> {
        let next_hop = self.route_next_hop(target_ip)?;
        let destination_mac = self
            .arp
            .lookup(next_hop)
            .ok_or(ProtocolError::ArpCacheMiss)?;
        build_echo_frame(
            self.local_mac,
            destination_mac,
            self.local_ip,
            target_ip,
            self.allocate_ipv4_identification(),
            identifier,
            sequence,
            payload,
            8,
            output,
        )
    }

    /// Build a checksummed, unfragmented IPv4 UDP datagram to a resolved peer.
    pub fn build_udp_datagram(
        &self,
        target_ip: [u8; 4],
        source_port: u16,
        destination_port: u16,
        payload: &[u8],
        output: &mut [u8],
    ) -> Result<usize, ProtocolError> {
        let destination_mac = if target_ip == [255; 4] || target_ip == self.broadcast_ip {
            BROADCAST_MAC
        } else {
            let next_hop = self.route_next_hop(target_ip)?;
            self.arp
                .lookup(next_hop)
                .ok_or(ProtocolError::ArpCacheMiss)?
        };
        build_udp_frame(
            self.local_mac,
            destination_mac,
            self.local_ip,
            target_ip,
            self.allocate_ipv4_identification(),
            source_port,
            destination_port,
            payload,
            output,
        )
    }

    /// Build DHCP client traffic from 0.0.0.0:68 to 255.255.255.255:67.
    pub fn build_dhcp_datagram(
        &self,
        payload: &[u8],
        output: &mut [u8],
    ) -> Result<usize, ProtocolError> {
        build_udp_frame(
            self.local_mac,
            BROADCAST_MAC,
            [0; 4],
            [255; 4],
            self.allocate_ipv4_identification(),
            68,
            67,
            payload,
            output,
        )
    }

    /// Build a unicast DHCPREQUEST from the configured address to a server.
    /// The caller must have resolved the selected next hop through ARP.
    pub fn build_dhcp_unicast_datagram(
        &self,
        server_ip: [u8; 4],
        payload: &[u8],
        output: &mut [u8],
    ) -> Result<usize, ProtocolError> {
        let next_hop = self.route_next_hop(server_ip)?;
        let destination_mac = self
            .arp
            .lookup(next_hop)
            .ok_or(ProtocolError::ArpCacheMiss)?;
        build_udp_frame(
            self.local_mac,
            destination_mac,
            self.local_ip,
            server_ip,
            self.allocate_ipv4_identification(),
            68,
            67,
            payload,
            output,
        )
    }

    /// Build a T2 DHCPREQUEST from the current lease address to limited broadcast.
    pub fn build_dhcp_rebind_datagram(
        &self,
        payload: &[u8],
        output: &mut [u8],
    ) -> Result<usize, ProtocolError> {
        build_udp_frame(
            self.local_mac,
            BROADCAST_MAC,
            self.local_ip,
            [255; 4],
            self.allocate_ipv4_identification(),
            68,
            67,
            payload,
            output,
        )
    }

    /// Validate and consume one received frame, optionally constructing an ARP or echo reply.
    pub fn process_frame(
        &mut self,
        frame: &[u8],
        output: &mut [u8],
    ) -> Result<ProcessOutcome, ProtocolError> {
        let ethernet = parse_ethernet_header_reassembled(frame).map_err(ProtocolError::Ethernet)?;
        if ethernet.destination != self.local_mac && ethernet.destination != BROADCAST_MAC {
            return Ok(ProcessOutcome::ignored());
        }
        let body = &frame[ETHERNET_HEADER_BYTES..];
        match ethernet.ether_type {
            ETHERNET_TYPE_ARP => {
                let arp = parse_arp_packet(body)?;
                if arp.sender_mac != ethernet.source || !is_unicast_mac(arp.sender_mac) {
                    return Err(ProtocolError::ArpInvalidSourceMac);
                }
                if arp.sender_ip == [0; 4] || arp.sender_ip == [255; 4] {
                    return Err(ProtocolError::ArpInvalidSourceIp);
                }
                match arp.operation {
                    1 if arp.target_ip == self.local_ip => {
                        self.arp.insert(arp.sender_ip, arp.sender_mac);
                        let length = build_arp_reply(
                            self.local_mac,
                            self.local_ip,
                            arp.sender_mac,
                            arp.sender_ip,
                            output,
                        )?;
                        Ok(ProcessOutcome {
                            kind: FrameKind::ArpRequest,
                            response_len: Some(length),
                        })
                    }
                    1 => Ok(ProcessOutcome::ignored()),
                    2 if arp.target_ip == self.local_ip
                        && arp.target_mac == self.local_mac
                        && ethernet.destination == self.local_mac =>
                    {
                        self.arp.insert(arp.sender_ip, arp.sender_mac);
                        Ok(ProcessOutcome {
                            kind: FrameKind::ArpReply,
                            response_len: None,
                        })
                    }
                    2 => Ok(ProcessOutcome::ignored()),
                    _ => Ok(ProcessOutcome::ignored()),
                }
            }
            ETHERNET_TYPE_IPV4 => {
                if ethernet.destination != self.local_mac && ethernet.destination != BROADCAST_MAC {
                    return Ok(ProcessOutcome::ignored());
                }
                let ipv4 = parse_ipv4_packet(body)?;
                let ipv4_broadcast =
                    ipv4.destination == [255; 4] || ipv4.destination == self.broadcast_ip;
                if ipv4.destination != self.local_ip && !ipv4_broadcast {
                    return Ok(ProcessOutcome::ignored());
                }
                if ipv4.protocol == 17 {
                    if !is_unicast_mac(ethernet.source)
                        || ipv4.source == [0; 4]
                        || ipv4.source == [255; 4]
                    {
                        return Err(ProtocolError::ArpInvalidSourceIp);
                    }
                    let udp = parse_udp_packet(ipv4.source, ipv4.destination, ipv4.payload)?;
                    if udp.source_port == 67 && udp.destination_port == 68 {
                        return Ok(ProcessOutcome {
                            kind: FrameKind::DhcpDatagram,
                            response_len: None,
                        });
                    }
                    return Ok(ProcessOutcome {
                        kind: FrameKind::UdpDatagram,
                        response_len: None,
                    });
                }
                if ipv4.destination != self.local_ip {
                    return Ok(ProcessOutcome::ignored());
                }
                if ipv4.protocol == 6 {
                    return Ok(ProcessOutcome {
                        kind: FrameKind::TcpSegment,
                        response_len: None,
                    });
                }
                if ipv4.protocol != 1 {
                    return self.build_protocol_unreachable(ethernet, body, ipv4, output);
                }
                let icmp = parse_icmp_packet(ipv4.payload)?;
                if icmp.kind == 8 && icmp.code == 0 {
                    if !is_unicast_mac(ethernet.source) {
                        return Err(ProtocolError::ArpInvalidSourceMac);
                    }
                    if ipv4.source == [0; 4] || ipv4.source == [255; 4] {
                        return Err(ProtocolError::ArpInvalidSourceIp);
                    }
                    let length = build_echo_frame(
                        self.local_mac,
                        ethernet.source,
                        self.local_ip,
                        ipv4.source,
                        self.allocate_ipv4_identification(),
                        icmp.identifier,
                        icmp.sequence,
                        icmp.payload,
                        0,
                        output,
                    )?;
                    Ok(ProcessOutcome {
                        kind: FrameKind::IcmpEchoRequest,
                        response_len: Some(length),
                    })
                } else if icmp.kind == 0 && icmp.code == 0 {
                    Ok(ProcessOutcome {
                        kind: FrameKind::IcmpEchoReply,
                        response_len: None,
                    })
                } else {
                    Ok(ProcessOutcome::ignored())
                }
            }
            _ => Ok(ProcessOutcome::ignored()),
        }
    }

    /// Reply only to a valid unicast packet delivered to this host. The caller
    /// has already validated the IPv4 packet; the quote preserves its raw header
    /// (including options) and up to eight original payload bytes.
    fn build_protocol_unreachable(
        &self,
        ethernet: EthernetHeader,
        original_ip: &[u8],
        ipv4: Ipv4Packet<'_>,
        output: &mut [u8],
    ) -> Result<ProcessOutcome, ProtocolError> {
        let no_response = || ProcessOutcome {
            kind: FrameKind::UnsupportedIpv4Protocol,
            response_len: None,
        };
        if ethernet.destination != self.local_mac
            || !is_unicast_mac(ethernet.source)
            || ipv4.destination != self.local_ip
            || ipv4.source == self.local_ip
            || !is_unicast_ipv4(ipv4.source)
        {
            return Ok(no_response());
        }
        let Ok(next_hop) = self.route_next_hop(ipv4.source) else {
            return Ok(no_response());
        };
        let destination_mac = if next_hop == ipv4.source {
            ethernet.source
        } else if let Some(mac) = self.arp.lookup(next_hop) {
            if ethernet.source != mac {
                return Ok(no_response());
            }
            mac
        } else {
            return Ok(no_response());
        };

        let header_length = ((original_ip[0] & 0x0f) as usize) * 4;
        let total_length = u16::from_be_bytes([original_ip[2], original_ip[3]]) as usize;
        let quote_length = total_length.min(header_length.saturating_add(8));
        let quote = original_ip
            .get(..quote_length)
            .ok_or(ProtocolError::Ipv4Truncated)?;
        let icmp_length = ICMP_HEADER_BYTES
            .checked_add(quote.len())
            .ok_or(ProtocolError::PayloadTooLarge)?;
        let ip_length = IPV4_HEADER_BYTES
            .checked_add(icmp_length)
            .ok_or(ProtocolError::PayloadTooLarge)?;
        if ip_length > MAX_IPV4_DATAGRAM_BYTES {
            return Err(ProtocolError::PayloadTooLarge);
        }
        let frame_length = padded_frame_length(ETHERNET_HEADER_BYTES + ip_length);
        if frame_length > MAX_ETHERNET_FRAME_BYTES {
            return Err(ProtocolError::PayloadTooLarge);
        }
        if output.len() < frame_length {
            return Err(ProtocolError::OutputBufferTooSmall);
        }

        output[..frame_length].fill(0);
        write_ethernet_header(output, destination_mac, self.local_mac, ETHERNET_TYPE_IPV4);
        let ip = &mut output[ETHERNET_HEADER_BYTES..ETHERNET_HEADER_BYTES + ip_length];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(ip_length as u16).to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 1;
        ip[12..16].copy_from_slice(&self.local_ip);
        ip[16..20].copy_from_slice(&ipv4.source);
        let ip_checksum = internet_checksum(&ip[..IPV4_HEADER_BYTES]);
        ip[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

        let icmp = &mut ip[IPV4_HEADER_BYTES..];
        icmp[0] = 3;
        icmp[1] = 2;
        icmp[ICMP_HEADER_BYTES..].copy_from_slice(quote);
        let icmp_checksum = internet_checksum(icmp);
        icmp[2..4].copy_from_slice(&icmp_checksum.to_be_bytes());
        Ok(ProcessOutcome {
            kind: FrameKind::UnsupportedIpv4Protocol,
            response_len: Some(frame_length),
        })
    }
}

fn is_unicast_mac(mac: [u8; 6]) -> bool {
    mac != [0; 6] && mac != BROADCAST_MAC && mac[0] & 1 == 0
}

fn is_unicast_ipv4(address: [u8; 4]) -> bool {
    address != [0; 4]
        && address != [255; 4]
        && address[0] != 0
        && address[0] != 127
        && !(224..=255).contains(&address[0])
}

fn is_subnet_directed_broadcast(address: [u8; 4], netmask: [u8; 4]) -> bool {
    let host_mask = !ipv4_as_u32(netmask);
    host_mask != 0 && ipv4_as_u32(address) & host_mask == host_mask
}

fn ipv4_as_u32(address: [u8; 4]) -> u32 {
    u32::from_be_bytes(address)
}

fn subnet_network(address: [u8; 4], netmask: [u8; 4]) -> [u8; 4] {
    (ipv4_as_u32(address) & ipv4_as_u32(netmask)).to_be_bytes()
}

fn subnet_broadcast(address: [u8; 4], netmask: [u8; 4]) -> [u8; 4] {
    ((ipv4_as_u32(address) & ipv4_as_u32(netmask)) | !ipv4_as_u32(netmask)).to_be_bytes()
}

fn padded_frame_length(length: usize) -> usize {
    length.max(MIN_ETHERNET_FRAME_BYTES)
}

fn write_ethernet_header(
    output: &mut [u8],
    destination: [u8; 6],
    source: [u8; 6],
    ether_type: u16,
) {
    output[..6].copy_from_slice(&destination);
    output[6..12].copy_from_slice(&source);
    output[12..14].copy_from_slice(&ether_type.to_be_bytes());
}

fn write_arp_payload(
    output: &mut [u8],
    operation: u16,
    sender_mac: [u8; 6],
    sender_ip: [u8; 4],
    target_mac: [u8; 6],
    target_ip: [u8; 4],
) {
    output[..ARP_PACKET_BYTES].fill(0);
    output[0..2].copy_from_slice(&1u16.to_be_bytes());
    output[2..4].copy_from_slice(&ETHERNET_TYPE_IPV4.to_be_bytes());
    output[4] = 6;
    output[5] = 4;
    output[6..8].copy_from_slice(&operation.to_be_bytes());
    output[8..14].copy_from_slice(&sender_mac);
    output[14..18].copy_from_slice(&sender_ip);
    output[18..24].copy_from_slice(&target_mac);
    output[24..28].copy_from_slice(&target_ip);
}

fn build_arp_reply(
    local_mac: [u8; 6],
    local_ip: [u8; 4],
    target_mac: [u8; 6],
    target_ip: [u8; 4],
    output: &mut [u8],
) -> Result<usize, ProtocolError> {
    let length = padded_frame_length(ETHERNET_HEADER_BYTES + ARP_PACKET_BYTES);
    if output.len() < length {
        return Err(ProtocolError::OutputBufferTooSmall);
    }
    output[..length].fill(0);
    write_ethernet_header(output, target_mac, local_mac, ETHERNET_TYPE_ARP);
    write_arp_payload(
        &mut output[ETHERNET_HEADER_BYTES..],
        2,
        local_mac,
        local_ip,
        target_mac,
        target_ip,
    );
    Ok(length)
}

fn build_echo_frame(
    source_mac: [u8; 6],
    destination_mac: [u8; 6],
    source_ip: [u8; 4],
    destination_ip: [u8; 4],
    ipv4_identification: u16,
    identifier: u16,
    sequence: u16,
    payload: &[u8],
    kind: u8,
    output: &mut [u8],
) -> Result<usize, ProtocolError> {
    let icmp_length = ICMP_HEADER_BYTES
        .checked_add(payload.len())
        .ok_or(ProtocolError::PayloadTooLarge)?;
    let ip_length = IPV4_HEADER_BYTES
        .checked_add(icmp_length)
        .ok_or(ProtocolError::PayloadTooLarge)?;
    if ip_length > MAX_IPV4_DATAGRAM_BYTES || icmp_length > u16::MAX as usize {
        return Err(ProtocolError::PayloadTooLarge);
    }
    let frame_length = padded_frame_length(ETHERNET_HEADER_BYTES + ip_length);
    if frame_length > MAX_IPV4_ETHERNET_FRAME_BYTES {
        return Err(ProtocolError::PayloadTooLarge);
    }
    if output.len() < frame_length {
        return Err(ProtocolError::OutputBufferTooSmall);
    }
    output[..frame_length].fill(0);
    write_ethernet_header(output, destination_mac, source_mac, ETHERNET_TYPE_IPV4);
    let ip = &mut output[ETHERNET_HEADER_BYTES..ETHERNET_HEADER_BYTES + ip_length];
    ip[0] = 0x45;
    ip[1] = 0;
    ip[2..4].copy_from_slice(&(ip_length as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&ipv4_identification.to_be_bytes());
    ip[6..8].fill(0); // The IPv4 output path fragments when required.
    ip[8] = 64;
    ip[9] = 1;
    ip[10..12].fill(0);
    ip[12..16].copy_from_slice(&source_ip);
    ip[16..20].copy_from_slice(&destination_ip);
    let header_checksum = internet_checksum(&ip[..IPV4_HEADER_BYTES]);
    ip[10..12].copy_from_slice(&header_checksum.to_be_bytes());

    let icmp = &mut ip[IPV4_HEADER_BYTES..];
    icmp[0] = kind;
    icmp[1] = 0;
    icmp[2..4].fill(0);
    icmp[4..6].copy_from_slice(&identifier.to_be_bytes());
    icmp[6..8].copy_from_slice(&sequence.to_be_bytes());
    icmp[ICMP_HEADER_BYTES..].copy_from_slice(payload);
    let icmp_checksum = internet_checksum(icmp);
    icmp[2..4].copy_from_slice(&icmp_checksum.to_be_bytes());
    Ok(frame_length)
}

fn build_udp_frame(
    source_mac: [u8; 6],
    destination_mac: [u8; 6],
    source_ip: [u8; 4],
    destination_ip: [u8; 4],
    ipv4_identification: u16,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
    output: &mut [u8],
) -> Result<usize, ProtocolError> {
    if payload.len() > MAX_UDP_PAYLOAD_BYTES {
        return Err(ProtocolError::PayloadTooLarge);
    }
    let udp_length = UDP_HEADER_BYTES
        .checked_add(payload.len())
        .ok_or(ProtocolError::PayloadTooLarge)?;
    let ip_length = IPV4_HEADER_BYTES
        .checked_add(udp_length)
        .ok_or(ProtocolError::PayloadTooLarge)?;
    let frame_length = padded_frame_length(ETHERNET_HEADER_BYTES + ip_length);
    if frame_length > MAX_IPV4_ETHERNET_FRAME_BYTES {
        return Err(ProtocolError::PayloadTooLarge);
    }
    if output.len() < frame_length {
        return Err(ProtocolError::OutputBufferTooSmall);
    }
    output[..frame_length].fill(0);
    write_ethernet_header(output, destination_mac, source_mac, ETHERNET_TYPE_IPV4);
    let ip = &mut output[ETHERNET_HEADER_BYTES..ETHERNET_HEADER_BYTES + ip_length];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_length as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&ipv4_identification.to_be_bytes());
    ip[6..8].fill(0);
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&source_ip);
    ip[16..20].copy_from_slice(&destination_ip);
    let header_checksum = internet_checksum(&ip[..IPV4_HEADER_BYTES]);
    ip[10..12].copy_from_slice(&header_checksum.to_be_bytes());

    let udp = &mut ip[IPV4_HEADER_BYTES..];
    udp[0..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_length as u16).to_be_bytes());
    udp[UDP_HEADER_BYTES..].copy_from_slice(payload);
    let checksum = udp_checksum(source_ip, destination_ip, udp);
    udp[6..8].copy_from_slice(&(if checksum == 0 { 0xffff } else { checksum }).to_be_bytes());
    Ok(frame_length)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RingError {
    ZeroCapacity,
    Full,
    IndexOutOfRange,
    NotInFlight,
}

/// Fixed-size model for TX descriptor ownership. A descriptor remains busy until
/// hardware reports completion and the driver calls `complete` for that index.
pub struct TxRingState<const N: usize> {
    busy: [bool; N],
    next: usize,
}

impl<const N: usize> TxRingState<N> {
    pub const fn new() -> Self {
        Self {
            busy: [false; N],
            next: 0,
        }
    }

    #[cfg(any(test, northstar_e1000_test))]
    pub const fn capacity(&self) -> usize {
        N
    }

    pub const fn next_index(&self) -> Option<usize> {
        if N == 0 {
            None
        } else {
            Some(self.next)
        }
    }

    pub fn is_busy(&self, index: usize) -> Result<bool, RingError> {
        if N == 0 {
            return Err(RingError::ZeroCapacity);
        }
        self.busy
            .get(index)
            .copied()
            .ok_or(RingError::IndexOutOfRange)
    }

    /// Reserve exactly the next in-order descriptor and advance with wraparound.
    pub fn reserve(&mut self) -> Result<usize, RingError> {
        if N == 0 {
            return Err(RingError::ZeroCapacity);
        }
        let index = self.next;
        if self.busy[index] {
            return Err(RingError::Full);
        }
        self.busy[index] = true;
        self.next = if index + 1 == N { 0 } else { index + 1 };
        Ok(index)
    }

    /// Return a completed descriptor to software ownership.
    pub fn complete(&mut self, index: usize) -> Result<(), RingError> {
        if N == 0 {
            return Err(RingError::ZeroCapacity);
        }
        let Some(busy) = self.busy.get_mut(index) else {
            return Err(RingError::IndexOutOfRange);
        };
        if !*busy {
            return Err(RingError::NotInFlight);
        }
        *busy = false;
        Ok(())
    }
}

impl<const N: usize> Default for TxRingState<N> {
    fn default() -> Self {
        Self::new()
    }
}
