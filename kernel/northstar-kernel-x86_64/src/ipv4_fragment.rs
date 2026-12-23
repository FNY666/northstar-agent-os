//! Bounded IPv4 fragmentation and reassembly primitives.
//!
//! The e1000 driver still handles one physical Ethernet frame at a time. This
//! module splits complete IPv4 datagrams for transmission and reassembles
//! received fragments before any transport parser is allowed to see them.

use crate::network::{self, ProtocolError};

const IPV4_MIN_HEADER_BYTES: usize = network::IPV4_HEADER_BYTES;
const IPV4_MAX_HEADER_BYTES: usize = 60;
const IPV4_OPTIONS_MAX_BYTES: usize = IPV4_MAX_HEADER_BYTES - IPV4_MIN_HEADER_BYTES;
const IPV4_REASSEMBLY_PAYLOAD_BYTES: usize =
    network::MAX_IPV4_DATAGRAM_BYTES - IPV4_MIN_HEADER_BYTES;
const IPV4_REASSEMBLY_BITMAP_BYTES: usize = IPV4_REASSEMBLY_PAYLOAD_BYTES.div_ceil(8);

/// Maximum concurrently retained incomplete IPv4 datagrams.
pub const IPV4_REASSEMBLY_CONTEXT_CAPACITY: usize = 4;
/// Expire incomplete datagrams after 60 seconds at the kernel's 100 Hz clock.
pub const IPV4_REASSEMBLY_TIMEOUT_TICKS: u64 = 6_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ipv4ReassemblyDropReason {
    Malformed,
    NonLocalDestination,
    Overlap,
    ConflictingFragments,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ipv4ReassemblyOutcome {
    /// The Ethernet frame is not a fragmented IPv4 datagram and should follow
    /// the ordinary network-stack path unchanged.
    NotFragment,
    /// A valid fragment was retained; no L4 consumer may see it yet.
    Pending,
    /// The matching context is complete and can be materialized by index.
    Complete(usize),
    /// The fragment was malformed, out of scope, overlapping or conflicting.
    Dropped(Ipv4ReassemblyDropReason),
}

#[derive(Clone, Copy)]
struct CopiedOptions {
    bytes: [u8; IPV4_OPTIONS_MAX_BYTES],
    length: usize,
}

impl CopiedOptions {
    const fn empty() -> Self {
        Self {
            bytes: [0; IPV4_OPTIONS_MAX_BYTES],
            length: 0,
        }
    }
}

/// Iterate over a complete IPv4 datagram as MTU-sized wire fragments.
///
/// `next_fragment` writes only the IPv4 header and payload. The caller supplies
/// the Ethernet header and pads the final physical Ethernet frame when needed.
pub struct Ipv4Fragmenter<'a> {
    datagram: &'a [u8],
    total_length: usize,
    header_length: usize,
    payload_length: usize,
    copied_options: CopiedOptions,
    maximum_fragment_payload: usize,
    next_payload_offset: usize,
    finished: bool,
}

impl<'a> Ipv4Fragmenter<'a> {
    pub fn new(datagram: &'a [u8]) -> Result<Self, ProtocolError> {
        if datagram.len() < IPV4_MIN_HEADER_BYTES {
            return Err(ProtocolError::Ipv4Truncated);
        }
        if datagram[0] >> 4 != 4 {
            return Err(ProtocolError::Ipv4InvalidVersion);
        }
        let header_length = ((datagram[0] & 0x0f) as usize) * 4;
        if !(IPV4_MIN_HEADER_BYTES..=IPV4_MAX_HEADER_BYTES).contains(&header_length) {
            return Err(ProtocolError::Ipv4InvalidHeaderLength);
        }
        if datagram.len() < header_length {
            return Err(ProtocolError::Ipv4Truncated);
        }
        let total_length = u16::from_be_bytes([datagram[2], datagram[3]]) as usize;
        if total_length < header_length
            || total_length > datagram.len()
            || total_length > network::MAX_IPV4_DATAGRAM_BYTES
        {
            return Err(ProtocolError::Ipv4InvalidTotalLength);
        }
        let validated = network::parse_ipv4_packet(&datagram[..total_length])?;
        let flags_and_offset = u16::from_be_bytes([datagram[6], datagram[7]]);
        if flags_and_offset & 0x8000 != 0
            || flags_and_offset & 0x2000 != 0
            || flags_and_offset & 0x1fff != 0
        {
            return Err(ProtocolError::Ipv4FragmentsUnsupported);
        }
        let payload_length = total_length - header_length;
        let copied_options = extract_copied_options(&datagram[..header_length], false)
            .map_err(|_| ProtocolError::Ipv4InvalidOptions)?;
        let maximum_fragment_payload = ((network::ETHERNET_MTU - header_length) / 8) * 8;
        if total_length > network::ETHERNET_MTU && maximum_fragment_payload == 0 {
            return Err(ProtocolError::PayloadTooLarge);
        }
        if total_length > network::ETHERNET_MTU && flags_and_offset & 0x4000 != 0 {
            return Err(ProtocolError::Ipv4FragmentationNeeded);
        }
        debug_assert_eq!(validated.payload.len(), payload_length);
        Ok(Self {
            datagram: &datagram[..total_length],
            total_length,
            header_length,
            payload_length,
            copied_options,
            maximum_fragment_payload,
            next_payload_offset: 0,
            finished: false,
        })
    }

    /// Write the next IPv4 packet fragment, returning its byte length. A
    /// datagram already within the MTU is emitted unchanged exactly once.
    pub fn next_fragment(&mut self, output: &mut [u8]) -> Result<Option<usize>, ProtocolError> {
        if self.finished {
            return Ok(None);
        }
        if self.total_length <= network::ETHERNET_MTU {
            if output.len() < self.total_length {
                return Err(ProtocolError::OutputBufferTooSmall);
            }
            output[..self.total_length].copy_from_slice(self.datagram);
            self.finished = true;
            return Ok(Some(self.total_length));
        }

        let payload_offset = self.next_payload_offset;
        let remaining = self.payload_length - payload_offset;
        let fragment_payload_length = remaining.min(self.maximum_fragment_payload);
        if fragment_payload_length == 0 {
            self.finished = true;
            return Ok(None);
        }
        let more_fragments = fragment_payload_length < remaining;
        let header_length = if payload_offset == 0 {
            self.header_length
        } else {
            IPV4_MIN_HEADER_BYTES + self.copied_options.length
        };
        let fragment_length = header_length + fragment_payload_length;
        if fragment_length > network::ETHERNET_MTU || output.len() < fragment_length {
            return Err(if fragment_length > network::ETHERNET_MTU {
                ProtocolError::PayloadTooLarge
            } else {
                ProtocolError::OutputBufferTooSmall
            });
        }

        if payload_offset == 0 {
            output[..self.header_length].copy_from_slice(&self.datagram[..self.header_length]);
        } else {
            output[..IPV4_MIN_HEADER_BYTES]
                .copy_from_slice(&self.datagram[..IPV4_MIN_HEADER_BYTES]);
            output[IPV4_MIN_HEADER_BYTES..header_length]
                .copy_from_slice(&self.copied_options.bytes[..self.copied_options.length]);
            output[0] = 0x40 | (header_length / 4) as u8;
        }
        let payload_start = self.header_length + payload_offset;
        output[header_length..fragment_length].copy_from_slice(
            &self.datagram[payload_start..payload_start + fragment_payload_length],
        );
        output[2..4].copy_from_slice(&(fragment_length as u16).to_be_bytes());
        let offset_units =
            u16::try_from(payload_offset / 8).map_err(|_| ProtocolError::Ipv4InvalidTotalLength)?;
        let fragment_flags = offset_units | if more_fragments { 0x2000 } else { 0 };
        output[6..8].copy_from_slice(&fragment_flags.to_be_bytes());
        output[10..12].fill(0);
        let checksum = network::internet_checksum(&output[..header_length]);
        output[10..12].copy_from_slice(&checksum.to_be_bytes());

        self.next_payload_offset += fragment_payload_length;
        if !more_fragments {
            self.finished = true;
        }
        Ok(Some(fragment_length))
    }
}

/// Failure while transmitting a complete Ethernet/IPv4 datagram through a
/// caller-provided physical-frame sender.
pub enum Ipv4TransmitError<E> {
    Protocol(ProtocolError),
    Device(E),
}

/// Send an Ethernet frame directly when it fits the MTU, otherwise emit its
/// IPv4 fragments one physical frame at a time through `transmit`.
pub fn send_fragmented_ethernet_frame<E>(
    frame: &[u8],
    mut transmit: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<(), Ipv4TransmitError<E>> {
    if frame.len() <= network::MAX_ETHERNET_FRAME_BYTES {
        return transmit(frame).map_err(Ipv4TransmitError::Device);
    }
    let ethernet = network::parse_ethernet_header_reassembled(frame)
        .map_err(|error| Ipv4TransmitError::Protocol(ProtocolError::Ethernet(error)))?;
    if ethernet.ether_type != network::ETHERNET_TYPE_IPV4 {
        return Err(Ipv4TransmitError::Protocol(ProtocolError::Ethernet(
            network::FrameError::Oversize,
        )));
    }
    let ip = frame
        .get(network::ETHERNET_HEADER_BYTES..)
        .ok_or(Ipv4TransmitError::Protocol(ProtocolError::Ethernet(
            network::FrameError::TruncatedHeader,
        )))?;
    let mut fragmenter = Ipv4Fragmenter::new(ip).map_err(Ipv4TransmitError::Protocol)?;
    let mut physical_frame = [0u8; network::MAX_ETHERNET_FRAME_BYTES];
    physical_frame[..network::ETHERNET_HEADER_BYTES]
        .copy_from_slice(&frame[..network::ETHERNET_HEADER_BYTES]);
    loop {
        let Some(ip_length) = fragmenter
            .next_fragment(&mut physical_frame[network::ETHERNET_HEADER_BYTES..])
            .map_err(Ipv4TransmitError::Protocol)?
        else {
            break;
        };
        let frame_length =
            (network::ETHERNET_HEADER_BYTES + ip_length).max(network::MIN_ETHERNET_FRAME_BYTES);
        physical_frame[network::ETHERNET_HEADER_BYTES + ip_length..frame_length].fill(0);
        transmit(&physical_frame[..frame_length]).map_err(Ipv4TransmitError::Device)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct ParsedFragment<'a> {
    source: [u8; 4],
    destination: [u8; 4],
    protocol: u8,
    identification: u16,
    offset: usize,
    more_fragments: bool,
    type_of_service: u8,
    ttl: u8,
    header: &'a [u8],
    payload: &'a [u8],
    copied_options: CopiedOptions,
}

fn parse_fragment(ip: &[u8]) -> Result<ParsedFragment<'_>, ProtocolError> {
    if ip.len() < IPV4_MIN_HEADER_BYTES {
        return Err(ProtocolError::Ipv4Truncated);
    }
    if ip[0] >> 4 != 4 {
        return Err(ProtocolError::Ipv4InvalidVersion);
    }
    let header_length = ((ip[0] & 0x0f) as usize) * 4;
    if !(IPV4_MIN_HEADER_BYTES..=IPV4_MAX_HEADER_BYTES).contains(&header_length) {
        return Err(ProtocolError::Ipv4InvalidHeaderLength);
    }
    if ip.len() < header_length {
        return Err(ProtocolError::Ipv4Truncated);
    }
    let total_length = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if total_length < header_length
        || total_length > ip.len()
        || total_length > network::ETHERNET_MTU
    {
        return Err(ProtocolError::Ipv4InvalidTotalLength);
    }
    if network::internet_checksum(&ip[..header_length]) != 0 {
        return Err(ProtocolError::Ipv4HeaderChecksum);
    }
    let flags_and_offset = u16::from_be_bytes([ip[6], ip[7]]);
    if flags_and_offset & 0x8000 != 0 || flags_and_offset & 0x4000 != 0 {
        return Err(ProtocolError::Ipv4FragmentInvalid);
    }
    let more_fragments = flags_and_offset & 0x2000 != 0;
    let offset = (flags_and_offset as usize & 0x1fff) * 8;
    let payload_length = total_length - header_length;
    let end = offset
        .checked_add(payload_length)
        .ok_or(ProtocolError::Ipv4FragmentInvalid)?;
    if payload_length == 0
        || (more_fragments && payload_length % 8 != 0)
        || end > IPV4_REASSEMBLY_PAYLOAD_BYTES
    {
        return Err(ProtocolError::Ipv4FragmentInvalid);
    }
    let copied_options = extract_copied_options(&ip[..header_length], offset != 0)
        .map_err(|_| ProtocolError::Ipv4InvalidOptions)?;
    let mut source = [0u8; 4];
    let mut destination = [0u8; 4];
    source.copy_from_slice(&ip[12..16]);
    destination.copy_from_slice(&ip[16..20]);
    Ok(ParsedFragment {
        source,
        destination,
        protocol: ip[9],
        identification: u16::from_be_bytes([ip[4], ip[5]]),
        offset,
        more_fragments,
        type_of_service: ip[1],
        ttl: ip[8],
        header: &ip[..header_length],
        payload: &ip[header_length..total_length],
        copied_options,
    })
}

fn extract_copied_options(header: &[u8], non_initial_fragment: bool) -> Result<CopiedOptions, ()> {
    if header.len() < IPV4_MIN_HEADER_BYTES || header.len() > IPV4_MAX_HEADER_BYTES {
        return Err(());
    }
    let mut result = CopiedOptions::empty();
    let mut cursor = IPV4_MIN_HEADER_BYTES;
    while cursor < header.len() {
        let option_type = header[cursor];
        if option_type == 0 {
            if header[cursor + 1..].iter().any(|byte| *byte != 0) {
                return Err(());
            }
            break;
        }
        if option_type == 1 {
            cursor += 1;
            continue;
        }
        if cursor + 2 > header.len() {
            return Err(());
        }
        let option_length = header[cursor + 1] as usize;
        if option_length < 2 || cursor + option_length > header.len() {
            return Err(());
        }
        if non_initial_fragment && option_type & 0x80 == 0 {
            return Err(());
        }
        if option_type & 0x80 != 0 {
            if result.length + option_length > IPV4_OPTIONS_MAX_BYTES {
                return Err(());
            }
            result.bytes[result.length..result.length + option_length]
                .copy_from_slice(&header[cursor..cursor + option_length]);
            result.length += option_length;
        }
        cursor += option_length;
    }
    let padded_length = (result.length + 3) & !3;
    if padded_length > IPV4_OPTIONS_MAX_BYTES {
        return Err(());
    }
    result.bytes[result.length..padded_length].fill(0);
    result.length = padded_length;
    Ok(result)
}

struct Ipv4ReassemblyContext {
    in_use: bool,
    source: [u8; 4],
    destination: [u8; 4],
    protocol: u8,
    identification: u16,
    last_seen: u64,
    type_of_service: u8,
    minimum_ttl: u8,
    copied_options: CopiedOptions,
    first_header_length: usize,
    first_header: [u8; IPV4_MAX_HEADER_BYTES],
    first_ethernet_header: [u8; network::ETHERNET_HEADER_BYTES],
    final_payload_length: Option<usize>,
    maximum_payload_end: usize,
    received_bytes: usize,
    received: [u8; IPV4_REASSEMBLY_BITMAP_BYTES],
    payload: [u8; IPV4_REASSEMBLY_PAYLOAD_BYTES],
}

impl Ipv4ReassemblyContext {
    const fn new() -> Self {
        Self {
            in_use: false,
            source: [0; 4],
            destination: [0; 4],
            protocol: 0,
            identification: 0,
            last_seen: 0,
            type_of_service: 0,
            minimum_ttl: 0,
            copied_options: CopiedOptions::empty(),
            first_header_length: 0,
            first_header: [0; IPV4_MAX_HEADER_BYTES],
            first_ethernet_header: [0; network::ETHERNET_HEADER_BYTES],
            final_payload_length: None,
            maximum_payload_end: 0,
            received_bytes: 0,
            received: [0; IPV4_REASSEMBLY_BITMAP_BYTES],
            payload: [0; IPV4_REASSEMBLY_PAYLOAD_BYTES],
        }
    }

    fn clear(&mut self) {
        self.in_use = false;
        self.source = [0; 4];
        self.destination = [0; 4];
        self.protocol = 0;
        self.identification = 0;
        self.last_seen = 0;
        self.type_of_service = 0;
        self.minimum_ttl = 0;
        self.copied_options = CopiedOptions::empty();
        self.first_header_length = 0;
        self.first_header.fill(0);
        self.first_ethernet_header.fill(0);
        self.final_payload_length = None;
        self.maximum_payload_end = 0;
        self.received_bytes = 0;
        self.received.fill(0);
    }

    fn matches(&self, fragment: &ParsedFragment<'_>) -> bool {
        self.in_use
            && self.source == fragment.source
            && self.destination == fragment.destination
            && self.protocol == fragment.protocol
            && self.identification == fragment.identification
    }

    fn has_received(&self, offset: usize) -> bool {
        self.received[offset / 8] & (1 << (offset % 8)) != 0
    }

    fn mark_received(&mut self, offset: usize) {
        self.received[offset / 8] |= 1 << (offset % 8);
    }
}

/// Fixed-capacity IPv4 reassembly table. Any overlap invalidates the whole
/// datagram; incomplete buffers expire after `IPV4_REASSEMBLY_TIMEOUT_TICKS`.
pub struct Ipv4Reassembler {
    contexts: [Ipv4ReassemblyContext; IPV4_REASSEMBLY_CONTEXT_CAPACITY],
}

impl Ipv4Reassembler {
    pub const fn new() -> Self {
        Self {
            contexts: [const { Ipv4ReassemblyContext::new() }; IPV4_REASSEMBLY_CONTEXT_CAPACITY],
        }
    }

    #[cfg(any(test, northstar_e1000_test))]
    pub fn reset(&mut self) {
        for context in &mut self.contexts {
            context.clear();
        }
    }

    #[cfg(any(test, northstar_e1000_test))]
    pub fn active_contexts(&self) -> usize {
        self.contexts
            .iter()
            .filter(|context| context.in_use)
            .count()
    }

    /// Inspect one physical Ethernet frame and retain a valid fragment. The
    /// destination check prevents unrelated traffic from consuming reassembly
    /// state. Non-fragment traffic is returned untouched to the normal parser.
    pub fn ingest(
        &mut self,
        frame: &[u8],
        now_ticks: u64,
        local_mac: [u8; 6],
        local_ip: [u8; 4],
        broadcast_ip: [u8; 4],
    ) -> Ipv4ReassemblyOutcome {
        self.expire(now_ticks);
        let Ok(ethernet) = network::parse_ethernet_header(frame) else {
            return Ipv4ReassemblyOutcome::NotFragment;
        };
        if ethernet.ether_type != network::ETHERNET_TYPE_IPV4 {
            return Ipv4ReassemblyOutcome::NotFragment;
        }
        let ip = &frame[network::ETHERNET_HEADER_BYTES..];
        if ip.len() < 8 {
            return Ipv4ReassemblyOutcome::NotFragment;
        }
        let flags_and_offset = u16::from_be_bytes([ip[6], ip[7]]);
        if flags_and_offset & (0x2000 | 0x1fff) == 0 {
            return Ipv4ReassemblyOutcome::NotFragment;
        }
        let fragment = match parse_fragment(ip) {
            Ok(fragment) => fragment,
            Err(_) => return Ipv4ReassemblyOutcome::Dropped(Ipv4ReassemblyDropReason::Malformed),
        };
        if (ethernet.destination != local_mac && ethernet.destination != network::BROADCAST_MAC)
            || (fragment.destination != local_ip
                && fragment.destination != broadcast_ip
                && fragment.destination != [255; 4])
        {
            return Ipv4ReassemblyOutcome::Dropped(Ipv4ReassemblyDropReason::NonLocalDestination);
        }

        let context_index = if let Some(index) = self
            .contexts
            .iter()
            .position(|context| context.matches(&fragment))
        {
            index
        } else {
            let index = self
                .contexts
                .iter()
                .position(|context| !context.in_use)
                .unwrap_or_else(|| {
                    let mut oldest_index = 0;
                    let mut oldest_age = 0;
                    for (index, context) in self.contexts.iter().enumerate() {
                        let age = now_ticks.wrapping_sub(context.last_seen);
                        if age >= oldest_age {
                            oldest_age = age;
                            oldest_index = index;
                        }
                    }
                    oldest_index
                });
            let context = &mut self.contexts[index];
            context.clear();
            context.in_use = true;
            context.source = fragment.source;
            context.destination = fragment.destination;
            context.protocol = fragment.protocol;
            context.identification = fragment.identification;
            context.last_seen = now_ticks;
            context.type_of_service = fragment.type_of_service;
            context.minimum_ttl = fragment.ttl;
            context.copied_options = fragment.copied_options;
            index
        };

        let context = &mut self.contexts[context_index];
        let same_dscp = context.type_of_service & 0xfc == fragment.type_of_service & 0xfc;
        let Some(merged_ecn) = merge_ecn(
            context.type_of_service & 0x03,
            fragment.type_of_service & 0x03,
        ) else {
            context.clear();
            return Ipv4ReassemblyOutcome::Dropped(Ipv4ReassemblyDropReason::ConflictingFragments);
        };
        if !same_dscp
            || context.copied_options.length != fragment.copied_options.length
            || context.copied_options.bytes[..context.copied_options.length]
                != fragment.copied_options.bytes[..fragment.copied_options.length]
        {
            context.clear();
            return Ipv4ReassemblyOutcome::Dropped(Ipv4ReassemblyDropReason::ConflictingFragments);
        }
        context.type_of_service = (context.type_of_service & 0xfc) | merged_ecn;
        context.minimum_ttl = context.minimum_ttl.min(fragment.ttl);

        let fragment_end = fragment.offset + fragment.payload.len();
        if context
            .final_payload_length
            .is_some_and(|final_length| fragment_end > final_length)
            || (!fragment.more_fragments
                && context
                    .final_payload_length
                    .is_some_and(|old_length| old_length != fragment_end))
        {
            context.clear();
            return Ipv4ReassemblyOutcome::Dropped(Ipv4ReassemblyDropReason::ConflictingFragments);
        }
        if fragment
            .offset
            .checked_add(fragment.payload.len())
            .is_none_or(|end| end > IPV4_REASSEMBLY_PAYLOAD_BYTES)
        {
            context.clear();
            return Ipv4ReassemblyOutcome::Dropped(Ipv4ReassemblyDropReason::Malformed);
        }
        if (fragment.offset..fragment_end).any(|offset| context.has_received(offset)) {
            context.clear();
            return Ipv4ReassemblyOutcome::Dropped(Ipv4ReassemblyDropReason::Overlap);
        }
        if fragment.offset == 0 {
            if context.first_header_length != 0 {
                context.clear();
                return Ipv4ReassemblyOutcome::Dropped(Ipv4ReassemblyDropReason::Overlap);
            }
            let Some(total_with_header) = fragment
                .header
                .len()
                .checked_add(context.final_payload_length.unwrap_or(fragment_end))
            else {
                context.clear();
                return Ipv4ReassemblyOutcome::Dropped(Ipv4ReassemblyDropReason::Malformed);
            };
            if total_with_header > network::MAX_IPV4_DATAGRAM_BYTES {
                context.clear();
                return Ipv4ReassemblyOutcome::Dropped(Ipv4ReassemblyDropReason::Malformed);
            }
            context.first_header_length = fragment.header.len();
            context.first_header[..fragment.header.len()].copy_from_slice(fragment.header);
            context
                .first_ethernet_header
                .copy_from_slice(&frame[..network::ETHERNET_HEADER_BYTES]);
        }
        if !fragment.more_fragments {
            context.final_payload_length = Some(fragment_end);
            if context.maximum_payload_end > fragment_end {
                context.clear();
                return Ipv4ReassemblyOutcome::Dropped(
                    Ipv4ReassemblyDropReason::ConflictingFragments,
                );
            }
        }
        context.payload[fragment.offset..fragment_end].copy_from_slice(fragment.payload);
        for offset in fragment.offset..fragment_end {
            context.mark_received(offset);
        }
        context.received_bytes += fragment.payload.len();
        context.maximum_payload_end = context.maximum_payload_end.max(fragment_end);
        context.last_seen = now_ticks;

        let complete = context.first_header_length != 0
            && context
                .final_payload_length
                .is_some_and(|final_length| context.received_bytes == final_length);
        if complete {
            let final_length = context.final_payload_length.unwrap_or(0);
            if context.first_header_length + final_length > network::MAX_IPV4_DATAGRAM_BYTES {
                context.clear();
                return Ipv4ReassemblyOutcome::Dropped(Ipv4ReassemblyDropReason::Malformed);
            }
            Ipv4ReassemblyOutcome::Complete(context_index)
        } else {
            Ipv4ReassemblyOutcome::Pending
        }
    }

    /// Materialize a completed datagram as a synthetic Ethernet frame and free
    /// its context. The output may be larger than the physical Ethernet MTU.
    pub fn finish_into(&mut self, index: usize, output: &mut [u8]) -> Result<usize, ProtocolError> {
        let context = self
            .contexts
            .get_mut(index)
            .ok_or(ProtocolError::Ipv4FragmentInvalid)?;
        let final_payload_length = context
            .final_payload_length
            .ok_or(ProtocolError::Ipv4FragmentInvalid)?;
        if !context.in_use || context.first_header_length == 0 {
            return Err(ProtocolError::Ipv4FragmentInvalid);
        }
        let header_length = context.first_header_length;
        let ip_length = header_length
            .checked_add(final_payload_length)
            .ok_or(ProtocolError::Ipv4InvalidTotalLength)?;
        let frame_length = network::ETHERNET_HEADER_BYTES
            .checked_add(ip_length)
            .ok_or(ProtocolError::Ipv4InvalidTotalLength)?;
        if ip_length > network::MAX_IPV4_DATAGRAM_BYTES || output.len() < frame_length {
            return Err(ProtocolError::OutputBufferTooSmall);
        }
        output[..network::ETHERNET_HEADER_BYTES].copy_from_slice(&context.first_ethernet_header);
        let ip_start = network::ETHERNET_HEADER_BYTES;
        let ip_end = ip_start + ip_length;
        let ip = &mut output[ip_start..ip_end];
        ip[..header_length].copy_from_slice(&context.first_header[..header_length]);
        ip[1] = context.type_of_service;
        ip[2..4].copy_from_slice(&(ip_length as u16).to_be_bytes());
        ip[6..8].fill(0);
        ip[8] = context.minimum_ttl;
        ip[10..12].fill(0);
        ip[header_length..].copy_from_slice(&context.payload[..final_payload_length]);
        let checksum = network::internet_checksum(&ip[..header_length]);
        ip[10..12].copy_from_slice(&checksum.to_be_bytes());
        context.clear();
        Ok(frame_length)
    }

    pub fn expire(&mut self, now_ticks: u64) {
        for context in &mut self.contexts {
            if context.in_use
                && now_ticks.wrapping_sub(context.last_seen) >= IPV4_REASSEMBLY_TIMEOUT_TICKS
            {
                context.clear();
            }
        }
    }
}

impl Default for Ipv4Reassembler {
    fn default() -> Self {
        Self::new()
    }
}

fn merge_ecn(left: u8, right: u8) -> Option<u8> {
    match (left, right) {
        (0, 0) => Some(0),
        (0, _) | (_, 0) => None,
        (3, _) | (_, 3) => Some(3),
        (1, 2) | (2, 1) => Some(3),
        (value, other) if value == other => Some(value),
        _ => None,
    }
}
