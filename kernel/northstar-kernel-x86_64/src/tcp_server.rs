//! Two-slot bounded TCP/IPv4 echo listener for the OS_ROOT shell.
//!
//! Every peer owns a fixed kernel control block and bounded stream buffers. The
//! synchronous listener polls all active slots on each receive iteration; it has
//! no heap-backed sockets and never retains a user pointer.

use core::ptr::{addr_of, addr_of_mut};

use crate::network::{self, MAX_ETHERNET_FRAME_BYTES};
use crate::tcp;

use super::{TcpControlBlock, TcpFailure, TcpState};

const MAX_SERVER_ARGUMENT_BYTES: usize = 16;
const TCP_SERVER_MAX_SLOTS: usize = 2;
// A zero-window peer cannot keep its slot alive indefinitely by sending probes.
const TCP_SERVER_PERSIST_TIMEOUT_TICKS: u64 = tcp::TCP_MAX_RETRY_LIFETIME_TICKS;
const TCP_SERVER_FIN_MAX_RETRANSMISSIONS: u8 = 6;
const TCP_SERVER_IDLE_POLL_LIMIT: u32 = tcp::SERVER_IDLE_POLL_LIMIT;
const TCP_SERVER_IDLE_TIMEOUT_TICKS: u64 = tcp::RTO_MAX_TICKS + tcp::TCP_TICK_HZ;
const TCP_SERVER_INCOMPLETE_WAIT_TICKS: u64 = TCP_SERVER_IDLE_TIMEOUT_TICKS + tcp::TCP_TICK_HZ;

static mut SERVER_CONNECTIONS: [TcpControlBlock; TCP_SERVER_MAX_SLOTS] =
    [TcpControlBlock::new(), TcpControlBlock::new()];
static mut SERVER_ACTIVE: bool = false;
static mut SERVER_LOCAL_IP: [u8; 4] = [0; 4];
static mut SERVER_LOCAL_PORT: u16 = 0;
static mut SERVER_ACTIVITY_GENERATION: u32 = 0;
static mut SERVER_MAX_CONNECTIONS: usize = 1;
static mut SERVER_REQUESTED_COMPLETIONS: usize = 1;
static mut SERVER_COMPLETED: usize = 0;
static mut SERVER_ACCEPTED: usize = 0;
static mut USER_LISTENER_MODE: bool = false;

fn connection(index: usize) -> &'static TcpControlBlock {
    unsafe {
        &(*addr_of!(SERVER_CONNECTIONS)
            .cast::<TcpControlBlock>()
            .add(index))
    }
}

fn connection_mut(index: usize) -> &'static mut TcpControlBlock {
    unsafe {
        &mut (*addr_of_mut!(SERVER_CONNECTIONS)
            .cast::<TcpControlBlock>()
            .add(index))
    }
}

pub(super) fn is_active() -> bool {
    unsafe { addr_of!(SERVER_ACTIVE).read() }
}

fn note_server_activity() {
    unsafe {
        let generation = addr_of!(SERVER_ACTIVITY_GENERATION).read().wrapping_add(1);
        addr_of_mut!(SERVER_ACTIVITY_GENERATION).write(generation);
    }
}

/// Start the one bounded listener used by the CPL3 socket API. The listener is
/// metadata-only; its pending handshakes occupy at most `backlog` fixed slots.
pub(super) fn listen_user(local_ip: [u8; 4], port: u16, backlog: usize) -> Result<(), i64> {
    if is_active() || !(1..=TCP_SERVER_MAX_SLOTS).contains(&backlog) {
        return Err(super::ERROR_ADDRESS_IN_USE);
    }
    for slot in 0..TCP_SERVER_MAX_SLOTS {
        *connection_mut(slot) = TcpControlBlock::new();
    }
    unsafe {
        addr_of_mut!(SERVER_LOCAL_IP).write(local_ip);
        addr_of_mut!(SERVER_LOCAL_PORT).write(port);
        addr_of_mut!(SERVER_MAX_CONNECTIONS).write(backlog);
        addr_of_mut!(SERVER_REQUESTED_COMPLETIONS).write(usize::MAX);
        addr_of_mut!(SERVER_COMPLETED).write(0);
        addr_of_mut!(SERVER_ACCEPTED).write(0);
        addr_of_mut!(SERVER_ACTIVITY_GENERATION).write(0);
        addr_of_mut!(USER_LISTENER_MODE).write(true);
        addr_of_mut!(SERVER_ACTIVE).write(true);
    }
    crate::serial_write(b"NORTHSTAR_NET_TCP_USER_LISTEN local=");
    super::write_ipv4(local_ip);
    crate::serial_write(b" port=");
    crate::serial_write_u32(port as u32);
    crate::serial_write(b" backlog=");
    crate::serial_write_u32(backlog as u32);
    crate::serial_write(b" connection_slots=2 max_stream=");
    crate::serial_write_u32(tcp::MAX_STREAM_BYTES as u32);
    crate::serial_write(b" mss=64\r\n");
    Ok(())
}

/// Release pending handshakes owned by a user listener; accepted sockets have
/// already moved to the task-owned user socket table and are cleaned there.
pub(super) fn stop_user_listener() {
    if !unsafe { addr_of!(USER_LISTENER_MODE).read() } {
        return;
    }
    for slot in 0..TCP_SERVER_MAX_SLOTS {
        if connection(slot).state != TcpState::Closed {
            let peer = connection(slot);
            let _ = send_packet(
                slot,
                peer.send_next,
                peer.receive_next,
                tcp::RST | tcp::ACK,
                0,
                &[],
            );
        }
        *connection_mut(slot) = TcpControlBlock::new();
    }
    unsafe {
        addr_of_mut!(SERVER_ACTIVE).write(false);
        addr_of_mut!(USER_LISTENER_MODE).write(false);
    }
}

/// Move one completed handshake out of the listener queue into a user socket.
pub(super) fn take_established() -> Option<TcpControlBlock> {
    if !unsafe { addr_of!(USER_LISTENER_MODE).read() } {
        return None;
    }
    let limit = unsafe { addr_of!(SERVER_MAX_CONNECTIONS).read() };
    for slot in 0..limit {
        if matches!(
            connection(slot).state,
            TcpState::Established | TcpState::CloseWait
        ) {
            let accepted = *connection(slot);
            *connection_mut(slot) = TcpControlBlock::new();
            return Some(accepted);
        }
    }
    None
}

/// Retransmit/expire only listener-owned handshakes; accepted streams are
/// serviced by the common task-owned socket path.
pub(super) fn service_user_pending() -> Result<(), TcpFailure> {
    if !unsafe { addr_of!(USER_LISTENER_MODE).read() } {
        return Ok(());
    }
    let now_ticks = super::tcp_current_ticks()?;
    let limit = unsafe { addr_of!(SERVER_MAX_CONNECTIONS).read() };
    for slot in 0..limit {
        if connection(slot).state == TcpState::Closed {
            continue;
        }
        {
            let peer = connection_mut(slot);
            peer.polls = peer.polls.wrapping_add(1);
            if let Some(failure) = peer.failure {
                log_slot_failure(slot, failure);
                *peer = TcpControlBlock::new();
                continue;
            }
            if !peer.pending
                && peer.peer_window != 0
                && peer.polls.wrapping_sub(peer.last_activity_poll) >= TCP_SERVER_IDLE_POLL_LIMIT
            {
                log_slot_failure(slot, TcpFailure::Timeout);
                *peer = TcpControlBlock::new();
                continue;
            }
        }
        let retry = {
            let peer = connection(slot);
            if peer.pending && peer.retransmission_timer.is_due(now_ticks) {
                if peer.retries >= retransmission_limit(peer) {
                    Some(Err(TcpFailure::Timeout))
                } else {
                    let retry_count = peer.retries + 1;
                    let interval = peer.retransmission_timer.rto_ticks();
                    let peer = connection_mut(slot);
                    peer.retries = retry_count;
                    peer.retransmission_timer.on_timeout(now_ticks);
                    Some(Ok((retry_count, interval)))
                }
            } else {
                None
            }
        };
        if let Some(retry) = retry {
            match retry {
                Err(failure) => {
                    log_slot_failure(slot, failure);
                    *connection_mut(slot) = TcpControlBlock::new();
                }
                Ok((retry_count, interval)) => {
                    crate::serial_write(b"NORTHSTAR_NET_TCP_USER_RETRANSMIT slot=");
                    crate::serial_write_u32(slot as u32);
                    crate::serial_write(b" retry=");
                    crate::serial_write_u32(retry_count as u32);
                    crate::serial_write(b" interval_ticks=");
                    crate::serial_write_u32(interval as u32);
                    crate::serial_write(b" next_rto_ticks=");
                    crate::serial_write_u32(
                        connection(slot).retransmission_timer.rto_ticks() as u32
                    );
                    crate::serial_write(b"\r\n");
                    if let Err(failure) = send_window_segment(slot, 0) {
                        *connection_mut(slot) = TcpControlBlock::new();
                        return Err(failure);
                    }
                }
            }
        }
    }
    Ok(())
}

/// Listen for the requested number of completed peers, with at most two active slots.
/// The legacy `tcp-serve PORT` spelling remains a one-peer server.
pub(super) fn serve(index: usize, address: u64) -> i64 {
    let mut arguments = [0u8; MAX_SERVER_ARGUMENT_BYTES];
    let length = match super::read_user_text(index, address, &mut arguments) {
        Ok(length) => length,
        Err(error) => return error,
    };
    let Some((port, requested_completions)) = parse_server_arguments(&arguments[..length]) else {
        return super::ERROR_INVALID_ARGUMENT;
    };
    if !unsafe { addr_of!(super::NETWORK_READY).read() } {
        crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_NO_DEVICE\r\n");
        return super::ERROR_NO_DEVICE;
    }

    let local_ip = unsafe { super::network_stack_mut() }.local_ip();
    unsafe {
        for slot in 0..TCP_SERVER_MAX_SLOTS {
            *connection_mut(slot) = TcpControlBlock::new();
        }
        addr_of_mut!(SERVER_LOCAL_IP).write(local_ip);
        addr_of_mut!(SERVER_LOCAL_PORT).write(port);
        addr_of_mut!(SERVER_MAX_CONNECTIONS).write(requested_completions);
        addr_of_mut!(SERVER_REQUESTED_COMPLETIONS).write(requested_completions);
        addr_of_mut!(SERVER_COMPLETED).write(0);
        addr_of_mut!(SERVER_ACCEPTED).write(0);
        addr_of_mut!(SERVER_ACTIVITY_GENERATION).write(0);
        addr_of_mut!(SERVER_ACTIVE).write(true);
    }

    crate::serial_write(b"NORTHSTAR_NET_TCP_LISTEN local=");
    super::write_ipv4(local_ip);
    crate::serial_write(b" port=");
    crate::serial_write_u32(port as u32);
    crate::serial_write(b" one_connection=");
    crate::serial_write_u32(u32::from(requested_completions == 1));
    crate::serial_write(b" max_connections=");
    crate::serial_write_u32(requested_completions as u32);
    crate::serial_write(b" requested_peers=");
    crate::serial_write_u32(requested_completions as u32);
    crate::serial_write(b" max_stream=");
    crate::serial_write_u32(tcp::MAX_SHELL_STREAM_BYTES as u32);
    crate::serial_write(b" mss=");
    crate::serial_write_u32(tcp::MSS_BYTES as u32);
    crate::serial_write(b" persist_timeout_ticks=");
    crate::serial_write_u32(TCP_SERVER_PERSIST_TIMEOUT_TICKS as u32);
    crate::serial_write(b" slot_idle_poll_limit=");
    crate::serial_write_u32(TCP_SERVER_IDLE_POLL_LIMIT);
    crate::serial_write(b" idle_timeout_ticks=");
    crate::serial_write_u32(TCP_SERVER_IDLE_TIMEOUT_TICKS as u32);
    crate::serial_write(b" incomplete_rx_idle_ticks=");
    crate::serial_write_u32(TCP_SERVER_IDLE_TIMEOUT_TICKS as u32);
    crate::serial_write(b"\r\n");

    let mut polls = 0u32;
    let mut observed_activity = unsafe { addr_of!(SERVER_ACTIVITY_GENERATION).read() };
    let mut last_activity_ticks = match super::tcp_current_ticks() {
        Ok(ticks) => ticks,
        Err(_) => return super::ERROR_IO,
    };
    let mut persist_wait_started_ticks = [None; TCP_SERVER_MAX_SLOTS];
    let mut io_failure = false;
    loop {
        let now_ticks = match super::tcp_current_ticks() {
            Ok(ticks) => ticks,
            Err(failure) => {
                crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_FAILURE reason=");
                write_failure(failure);
                crate::serial_write(b"\r\n");
                io_failure = true;
                break;
            }
        };
        let activity = unsafe { addr_of!(SERVER_ACTIVITY_GENERATION).read() };
        if activity != observed_activity {
            observed_activity = activity;
            polls = 0;
            last_activity_ticks = now_ticks;
        }
        let mut expired_persist_slots = [false; TCP_SERVER_MAX_SLOTS];
        for slot in 0..TCP_SERVER_MAX_SLOTS {
            let peer = connection(slot);
            let persist_wait_active = peer.state != TcpState::Closed
                && (peer.persist_timer.is_armed()
                    || peer.peer_window == 0
                    || (receive_window(peer) == 0 && !peer.peer_fin));
            if persist_wait_active {
                let started_ticks = *persist_wait_started_ticks[slot].get_or_insert(now_ticks);
                let elapsed_ticks = now_ticks.saturating_sub(started_ticks);
                expired_persist_slots[slot] = elapsed_ticks >= TCP_SERVER_PERSIST_TIMEOUT_TICKS;
            } else {
                persist_wait_started_ticks[slot] = None;
            }
        }
        for slot in 0..TCP_SERVER_MAX_SLOTS {
            if !expired_persist_slots[slot] {
                continue;
            }
            let peer = connection(slot);
            let _ = send_packet(
                slot,
                peer.send_next,
                peer.receive_next,
                tcp::RST | tcp::ACK,
                0,
                &[],
            );
            crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_PERSIST_TIMEOUT slot=");
            crate::serial_write_u32(slot as u32);
            crate::serial_write(b" timeout_ticks=");
            crate::serial_write_u32(TCP_SERVER_PERSIST_TIMEOUT_TICKS as u32);
            crate::serial_write(b"\r\n");
            log_slot_failure(slot, TcpFailure::Timeout);
            *connection_mut(slot) = TcpControlBlock::new();
            persist_wait_started_ticks[slot] = None;
            note_server_activity();
        }
        let persist_wait_active = (0..TCP_SERVER_MAX_SLOTS).any(|slot| {
            let peer = connection(slot);
            peer.state != TcpState::Closed
                && (peer.persist_timer.is_armed()
                    || peer.peer_window == 0
                    || (receive_window(peer) == 0 && !peer.peer_fin))
        });
        let incomplete_receive_active =
            (0..TCP_SERVER_MAX_SLOTS).any(|slot| has_incomplete_receive(connection(slot)));
        let active_connection =
            (0..TCP_SERVER_MAX_SLOTS).any(|slot| connection(slot).state != TcpState::Closed);
        let retry_wait_ticks = server_retry_wait_ticks();
        let retry_wait_ticks = if incomplete_receive_active {
            retry_wait_ticks.max(TCP_SERVER_INCOMPLETE_WAIT_TICKS)
        } else {
            retry_wait_ticks
        };
        let retry_lifetime_elapsed =
            now_ticks.saturating_sub(last_activity_ticks) >= retry_wait_ticks;
        if (!active_connection && !persist_wait_active && retry_lifetime_elapsed)
            || unsafe { addr_of!(SERVER_COMPLETED).read() }
                >= unsafe { addr_of!(SERVER_REQUESTED_COMPLETIONS).read() }
        {
            break;
        }
        if let Err(error) = super::poll_once() {
            super::report_tcp_io_error(error);
            io_failure = true;
            break;
        }
        if let Err(failure) = service_connections() {
            crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_FAILURE reason=");
            write_failure(failure);
            crate::serial_write(b"\r\n");
            io_failure = true;
            break;
        }
        polls = polls.wrapping_add(1);
        // This listener runs inside an interrupt-gate syscall. Sleep with IRQs
        // briefly enabled so the monotonic timer can advance its persist/RTO
        // deadlines and the NIC can wake the loop immediately for new frames.
        unsafe { core::arch::asm!("sti", "hlt", "cli", options(nomem, nostack)) };
    }

    let completed = unsafe { addr_of!(SERVER_COMPLETED).read() };
    let accepted = unsafe { addr_of!(SERVER_ACCEPTED).read() };
    for slot in 0..TCP_SERVER_MAX_SLOTS {
        let peer = connection(slot);
        if peer.state != TcpState::Closed {
            let _ = send_packet(
                slot,
                peer.send_next,
                peer.receive_next,
                tcp::RST | tcp::ACK,
                0,
                &[],
            );
        }
        *connection_mut(slot) = TcpControlBlock::new();
    }
    unsafe { addr_of_mut!(SERVER_ACTIVE).write(false) };

    if io_failure {
        return super::ERROR_IO;
    }
    if completed < requested_completions {
        crate::serial_write(b"NORTHSTAR_NET_TCP_FAILURE phase=");
        crate::serial_write(if accepted == 0 {
            b"server_accept" as &[u8]
        } else {
            b"server_receive" as &[u8]
        });
        crate::serial_write(b" reason=timeout retries=0 polls=");
        crate::serial_write_u32(polls);
        crate::serial_write(b"\r\n");
        return super::ERROR_TIMEOUT;
    }

    0
}

fn parse_server_arguments(arguments: &[u8]) -> Option<(u16, usize)> {
    let split = arguments.iter().position(|byte| *byte == b' ');
    let (port_bytes, count_bytes) = match split {
        Some(index) => (&arguments[..index], Some(&arguments[index + 1..])),
        None => (arguments, None),
    };
    let port = super::parse_udp_port(port_bytes)?;
    let count = match count_bytes {
        None => 1,
        Some(bytes) if bytes == b"1" => 1,
        Some(bytes) if bytes == b"2" => 2,
        Some(_) => return None,
    };
    Some((port, count))
}

/// Handle one IPv4/TCP frame while the OS_ROOT shell owns the listener syscall.
pub(super) fn service_frame(frame_length: usize) {
    let listener_active = is_active();
    let receive = unsafe { &*addr_of!(super::RECEIVE_BUFFER) };
    let Some(frame) = receive.get(..frame_length) else {
        return;
    };
    let Ok(ethernet) = network::parse_ethernet_header_reassembled(frame) else {
        return;
    };
    if ethernet.ether_type != network::ETHERNET_TYPE_IPV4 {
        return;
    }
    let Ok(ipv4) = network::parse_ipv4_packet(&frame[network::ETHERNET_HEADER_BYTES..]) else {
        return;
    };
    if ipv4.protocol != 6 {
        return;
    }
    let (local_ip, local_port) = if listener_active {
        unsafe {
            (
                addr_of!(SERVER_LOCAL_IP).read(),
                addr_of!(SERVER_LOCAL_PORT).read(),
            )
        }
    } else {
        (unsafe { super::network_stack_mut().local_ip() }, 0)
    };
    if ipv4.destination != local_ip {
        return;
    }
    let segment = match tcp::parse_segment(ipv4.source, ipv4.destination, ipv4.payload) {
        Ok(segment) => segment,
        Err(tcp::Error::InvalidChecksum) => {
            crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_DROP reason=checksum\r\n");
            return;
        }
        Err(_) => {
            crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_DROP reason=malformed_segment\r\n");
            return;
        }
    };
    let next_hop = match unsafe { super::network_stack_mut().route_next_hop(ipv4.source) } {
        Ok(next_hop) => next_hop,
        Err(_) => {
            crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_DROP reason=no_route\r\n");
            return;
        }
    };
    if unsafe { super::network_stack_mut().arp_lookup(next_hop) } != Some(ethernet.source) {
        crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_DROP reason=neighbor_mac\r\n");
        return;
    }
    if !listener_active {
        if segment.flags & tcp::RST == 0 {
            crate::serial_write(b"NORTHSTAR_NET_TCP_CLOSED_PORT_RESET port=");
            crate::serial_write_u32(segment.destination_port as u32);
            crate::serial_write(b"\r\n");
            let local_mac = unsafe { super::network_stack_mut().local_mac() };
            let _ = send_reset(
                local_ip,
                ipv4.source,
                local_mac,
                ethernet.source,
                segment.destination_port,
                segment.source_port,
                segment,
            );
        }
        return;
    }
    if segment.destination_port != local_port {
        if segment.flags & tcp::RST == 0 {
            let user_mode = unsafe { addr_of!(USER_LISTENER_MODE).read() };
            crate::serial_write(if user_mode {
                b"NORTHSTAR_NET_TCP_USER_REJECT reason=port_unbound port=" as &[u8]
            } else {
                b"NORTHSTAR_NET_TCP_SERVER_REJECT reason=port_unbound port="
            });
            crate::serial_write_u32(segment.destination_port as u32);
            crate::serial_write(b"\r\n");
            let local_mac = unsafe { super::network_stack_mut().local_mac() };
            let _ = send_reset(
                local_ip,
                ipv4.source,
                local_mac,
                ethernet.source,
                segment.destination_port,
                segment.source_port,
                segment,
            );
        }
        return;
    }

    for slot in 0..TCP_SERVER_MAX_SLOTS {
        let peer = connection(slot);
        if peer.state != TcpState::Closed
            && peer.local_ip == ipv4.destination
            && peer.remote_ip == ipv4.source
            && peer.local_port == segment.destination_port
            && peer.remote_port == segment.source_port
        {
            if peer.next_hop != next_hop {
                crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_DROP reason=connection_tuple\r\n");
                return;
            }
            handle_segment(slot, segment);
            return;
        }
    }

    if segment.flags & tcp::SYN != 0 && (segment.flags != tcp::SYN || !segment.payload.is_empty()) {
        crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_REJECT reason=unsupported_syn\r\n");
        let local_mac = unsafe { super::network_stack_mut().local_mac() };
        let _ = send_reset(
            local_ip,
            ipv4.source,
            local_mac,
            ethernet.source,
            local_port,
            segment.source_port,
            segment,
        );
        return;
    }
    if segment.flags == tcp::SYN && segment.payload.is_empty() {
        let max_connections = unsafe { addr_of!(SERVER_MAX_CONNECTIONS).read() };
        let user_mode = unsafe { addr_of!(USER_LISTENER_MODE).read() };
        let pending = (0..max_connections)
            .filter(|slot| connection(*slot).state != TcpState::Closed)
            .count();
        let capacity = if user_mode {
            super::tcp_user_available_slots().min(max_connections)
        } else {
            max_connections
        };
        let available = if pending < capacity {
            (0..max_connections).find(|slot| connection(*slot).state == TcpState::Closed)
        } else {
            None
        };
        if let Some(slot) = available {
            accept_syn(slot, ipv4.source, next_hop, local_ip, local_port, segment);
        } else {
            crate::serial_write(if user_mode {
                b"NORTHSTAR_NET_TCP_USER_REJECT reason=backlog_full_or_slots_full\r\n" as &[u8]
            } else {
                b"NORTHSTAR_NET_TCP_SERVER_REJECT reason=backlog_full"
            });
            if !user_mode {
                crate::serial_write(b"\r\n");
            }
            let local_mac = unsafe { super::network_stack_mut().local_mac() };
            let _ = send_reset(
                local_ip,
                ipv4.source,
                local_mac,
                ethernet.source,
                local_port,
                segment.source_port,
                segment,
            );
        }
        return;
    }

    crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_REJECT reason=connection_tuple\r\n");
    if segment.flags & tcp::RST == 0 {
        let local_mac = unsafe { super::network_stack_mut().local_mac() };
        let _ = send_reset(
            local_ip,
            ipv4.source,
            local_mac,
            ethernet.source,
            local_port,
            segment.source_port,
            segment,
        );
    }
}

fn accept_syn(
    slot: usize,
    remote_ip: [u8; 4],
    next_hop: [u8; 4],
    local_ip: [u8; 4],
    local_port: u16,
    segment: tcp::Segment<'_>,
) {
    let now_ticks = super::tcp_current_ticks().unwrap_or(0);
    let sequence = unsafe {
        let value = addr_of!(super::TCP_SEQUENCE).read().wrapping_add(1);
        addr_of_mut!(super::TCP_SEQUENCE).write(value);
        value
    };
    let initial_sequence = 0x4e53_0000u32
        ^ u32::from_be_bytes(local_ip)
        ^ ((local_port as u32) << 8)
        ^ segment.source_port as u32
        ^ sequence as u32;
    {
        let peer = connection_mut(slot);
        *peer = TcpControlBlock::new();
        peer.state = TcpState::SynReceived;
        peer.server_side = true;
        peer.initial_sequence = initial_sequence;
        peer.local_ip = local_ip;
        peer.remote_ip = remote_ip;
        peer.next_hop = next_hop;
        peer.local_port = local_port;
        peer.remote_port = segment.source_port;
        peer.send_unacknowledged = initial_sequence;
        peer.send_next = initial_sequence;
        peer.receive_next = segment.sequence.wrapping_add(1);
        peer.last_activity_ticks = now_ticks;
        peer.receive_reassembly.begin(peer.receive_next);
        super::tcp_update_peer_window(peer, segment.sequence, 0, segment.window, now_ticks);
    }
    unsafe {
        let accepted = addr_of!(SERVER_ACCEPTED).read().wrapping_add(1);
        addr_of_mut!(SERVER_ACCEPTED).write(accepted);
    }
    note_server_activity();
    crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_ACCEPT peer=");
    super::write_ipv4(remote_ip);
    crate::serial_write(b" peer_port=");
    crate::serial_write_u32(segment.source_port as u32);
    crate::serial_write(b" slot=");
    crate::serial_write_u32(slot as u32);
    crate::serial_write(b"\r\n");
    if let Err(failure) = queue_pending(slot, tcp::SYN | tcp::ACK, &[]) {
        connection_mut(slot).failure = Some(failure);
        return;
    }
    if let Err(failure) = send_pending(slot) {
        connection_mut(slot).failure = Some(failure);
    }
}

fn handle_segment(slot: usize, segment: tcp::Segment<'_>) {
    let mut send_ack = false;
    let mut retransmit_syn_ack = false;
    let mut retransmit_fast = false;
    let mut retransmit_partial_ack = false;
    let mut syn_timeout_reset = false;
    let mut connected = false;
    let mut congestion_event: Option<(&'static [u8], usize)> = None;
    let mut drop_reason: Option<&'static [u8]> = None;
    let now_ticks = super::tcp_current_ticks().unwrap_or(0);
    {
        let peer = connection_mut(slot);
        match peer.state {
            TcpState::SynReceived => {
                let final_ack_sequence_valid = sequence_segment_in_receive_window(
                    segment,
                    peer.receive_next,
                    receive_window(peer),
                );
                if segment.flags & tcp::RST != 0 {
                    if segment.sequence == peer.receive_next {
                        peer.failure = Some(TcpFailure::Reset);
                        note_server_activity();
                    } else {
                        drop_reason = Some(b"sequence");
                    }
                } else if segment.flags == tcp::SYN
                    && segment.sequence.wrapping_add(1) == peer.receive_next
                    && segment.payload.is_empty()
                {
                    retransmit_syn_ack = true;
                    note_server_activity();
                } else if segment.flags & tcp::ACK != 0
                    && segment.flags & (tcp::SYN | tcp::RST | tcp::URG | 0xc0) == 0
                    && final_ack_sequence_valid
                    && segment.acknowledgement == peer.send_next
                {
                    let had_syn_timeout = peer.retries != 0;
                    peer.send_unacknowledged = segment.acknowledgement;
                    peer.send_window.clear();
                    peer.pending = false;
                    peer.retransmission_timer.stop();
                    if had_syn_timeout {
                        peer.retransmission_timer.reset_after_syn_timeout();
                        syn_timeout_reset = true;
                    }
                    peer.retries = 0;
                    super::tcp_update_peer_window(
                        peer,
                        segment.sequence,
                        segment.acknowledgement,
                        segment.window,
                        now_ticks,
                    );
                    peer.fast_retransmit
                        .reset_baseline(segment.acknowledgement, peer.peer_window);
                    peer.state = TcpState::Established;
                    peer.last_activity_poll = peer.polls;
                    peer.last_activity_ticks = now_ticks;
                    note_server_activity();
                    connected = true;
                    congestion_event = Some((b"init", 0));
                    if !segment.payload.is_empty() || segment.flags & tcp::FIN != 0 {
                        match reassemble_segment(peer, segment) {
                            Ok(outcome) => {
                                super::tcp_report_reassembly(outcome);
                                if outcome.fin_consumed {
                                    peer.state = TcpState::CloseWait;
                                }
                                send_ack = true;
                            }
                            Err(_) => {
                                send_ack = true;
                                drop_reason = Some(b"reassembly_state");
                                peer.failure = Some(TcpFailure::Protocol);
                            }
                        }
                    }
                } else {
                    send_ack = true;
                    drop_reason = Some(b"handshake");
                }
            }
            TcpState::Established | TcpState::CloseWait | TcpState::LastAck => {
                if segment.flags & tcp::RST != 0 {
                    if segment.sequence == peer.receive_next {
                        peer.failure = Some(TcpFailure::Reset);
                        note_server_activity();
                    } else {
                        drop_reason = Some(b"sequence");
                    }
                } else if segment.flags == tcp::SYN
                    && segment.sequence.wrapping_add(1) == peer.receive_next
                    && segment.payload.is_empty()
                {
                    retransmit_syn_ack = true;
                    note_server_activity();
                } else if segment.flags & (tcp::URG | 0xc0) != 0 {
                    send_ack = true;
                    drop_reason = Some(b"unsupported_flags");
                } else if segment.flags & tcp::ACK == 0
                    || !sequence_segment_in_receive_window(
                        segment,
                        peer.receive_next,
                        receive_window(peer),
                    )
                {
                    send_ack = true;
                    let reason = if segment.flags & tcp::ACK == 0 {
                        &b"ack_flag"[..]
                    } else {
                        super::tcp_sequence_drop_reason(segment.sequence, peer.receive_next)
                    };
                    if reason == b"duplicate_data"
                        && super::tcp_ack_is_valid(peer, segment.acknowledgement)
                    {
                        peer.last_activity_poll = peer.polls;
                        peer.last_activity_ticks = now_ticks;
                        note_server_activity();
                    }
                    drop_reason = Some(reason);
                } else if !super::tcp_ack_is_valid(peer, segment.acknowledgement) {
                    send_ack = true;
                    drop_reason = Some(b"acknowledgement");
                } else {
                    peer.last_activity_poll = peer.polls;
                    peer.last_activity_ticks = now_ticks;
                    super::tcp_update_peer_window(
                        peer,
                        segment.sequence,
                        segment.acknowledgement,
                        segment.window,
                        now_ticks,
                    );
                    note_server_activity();
                    let oldest_segment_has_data = peer
                        .send_window
                        .segment(0)
                        .map_or(false, |window_segment| window_segment.length != 0);
                    let in_recovery = peer.fast_retransmit.in_recovery();
                    let duplicate_ack_in_recovery =
                        peer.fast_retransmit.is_duplicate_ack_in_recovery(
                            segment.acknowledgement,
                            peer.send_unacknowledged,
                            peer.send_next,
                            segment.flags,
                            segment.payload.len(),
                            peer.peer_window,
                            oldest_segment_has_data,
                        );
                    let acknowledged_data_bytes = peer
                        .send_window
                        .acknowledged_data_bytes(
                            segment.acknowledgement,
                            peer.send_unacknowledged,
                            peer.send_next,
                        )
                        .unwrap_or(0);
                    let acknowledgement_advanced =
                        segment.acknowledgement != peer.send_unacknowledged;
                    if duplicate_ack_in_recovery {
                        peer.congestion.acknowledge_duplicate_in_recovery();
                        congestion_event = Some((b"duplicate_ack", 0));
                    }
                    if peer.fast_retransmit.observe_ack(
                        segment.acknowledgement,
                        peer.send_unacknowledged,
                        peer.send_next,
                        segment.flags,
                        segment.payload.len(),
                        peer.peer_window,
                        oldest_segment_has_data,
                    ) {
                        if in_recovery {
                            retransmit_partial_ack = true;
                        } else {
                            retransmit_fast = true;
                            let flight_size = peer.send_window.data_bytes_in_flight();
                            peer.congestion.enter_fast_recovery(flight_size);
                            congestion_event = Some((b"fast_retransmit", flight_size));
                        }
                    }
                    let acknowledged =
                        match super::tcp_apply_ack(peer, segment.acknowledgement, now_ticks) {
                            Ok(acknowledged) => Some(acknowledged),
                            Err(_) => {
                                peer.failure = Some(TcpFailure::Protocol);
                                send_ack = true;
                                drop_reason = Some(b"acknowledgement_state");
                                None
                            }
                        };
                    if let Some(acknowledged) = acknowledged {
                        if acknowledgement_advanced {
                            if in_recovery {
                                if peer.fast_retransmit.in_recovery() {
                                    peer.congestion
                                        .acknowledge_partial_recovery(acknowledged_data_bytes);
                                    congestion_event =
                                        Some((b"partial_ack", acknowledged_data_bytes as usize));
                                } else {
                                    let flight_size = peer.send_window.data_bytes_in_flight();
                                    peer.congestion.complete_recovery(flight_size);
                                    congestion_event = Some((b"recovery_complete", flight_size));
                                }
                            } else if peer
                                .congestion
                                .acknowledge_new_data(acknowledged_data_bytes)
                            {
                                congestion_event =
                                    Some((b"ack_growth", acknowledged_data_bytes as usize));
                            }
                        }
                        let acknowledged_flags = acknowledged.acknowledged_flags;
                        if acknowledged_flags & tcp::FIN != 0 && peer.state == TcpState::LastAck {
                            peer.state = TcpState::Closed;
                        }
                        if peer.peer_fin
                            && (!segment.payload.is_empty() || segment.flags & tcp::FIN != 0)
                        {
                            send_ack = true;
                            drop_reason = Some(b"after_fin");
                        } else if !segment.payload.is_empty() || segment.flags & tcp::FIN != 0 {
                            match reassemble_segment(peer, segment) {
                                Ok(outcome) => {
                                    super::tcp_report_reassembly(outcome);
                                    if outcome.fin_consumed && peer.state == TcpState::Established {
                                        peer.state = TcpState::CloseWait;
                                    }
                                    send_ack = true;
                                }
                                Err(_) => {
                                    send_ack = true;
                                    drop_reason = Some(b"reassembly_state");
                                    peer.failure = Some(TcpFailure::Protocol);
                                }
                            }
                        }
                    }
                }
            }
            _ => return,
        }
    }
    if syn_timeout_reset {
        crate::serial_write(b"NORTHSTAR_NET_TCP_RTO_RESET reason=syn_timeout ticks=");
        crate::serial_write_u32(connection(slot).retransmission_timer.rto_ticks() as u32);
        crate::serial_write(b"\r\n");
    }
    if let Some(reason) = drop_reason {
        crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_DROP reason=");
        crate::serial_write(reason);
        crate::serial_write(b" slot=");
        crate::serial_write_u32(slot as u32);
        crate::serial_write(b"\r\n");
    }
    if let Some((event, bytes)) = congestion_event {
        super::tcp_report_congestion(b"server", Some(slot), event, connection(slot), bytes);
    }
    if connected {
        crate::serial_write(
            b"NORTHSTAR_NET_TCP_SERVER_CONNECTED state=established checksum=valid slot=",
        );
        crate::serial_write_u32(slot as u32);
        crate::serial_write(b"\r\n");
    }
    if retransmit_syn_ack {
        let pending = connection(slot).pending;
        if pending {
            if let Err(failure) = send_pending(slot) {
                connection_mut(slot).failure = Some(failure);
            }
        } else {
            let peer = connection(slot);
            if let Err(failure) = send_packet(
                slot,
                peer.initial_sequence,
                peer.receive_next,
                tcp::SYN | tcp::ACK,
                receive_window(peer),
                &[],
            ) {
                connection_mut(slot).failure = Some(failure);
            }
        }
        crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_DUPLICATE_SYN retransmit=syn_ack slot=");
        crate::serial_write_u32(slot as u32);
        crate::serial_write(b"\r\n");
    }
    if retransmit_fast {
        crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_FAST_RETRANSMIT slot=");
        crate::serial_write_u32(slot as u32);
        crate::serial_write(b" segment=oldest_unacknowledged\r\n");
        if let Err(failure) = send_window_segment(slot, 0) {
            connection_mut(slot).failure = Some(failure);
        }
    }
    if retransmit_partial_ack {
        crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_FAST_RECOVERY slot=");
        crate::serial_write_u32(slot as u32);
        crate::serial_write(b" partial_ack=1 segment=oldest_unacknowledged\r\n");
        if let Err(failure) = send_window_segment(slot, 0) {
            connection_mut(slot).failure = Some(failure);
        }
    }
    if send_ack {
        if let Err(failure) = send_ack_for(slot) {
            connection_mut(slot).failure = Some(failure);
        }
    }
}

fn service_connections() -> Result<(), TcpFailure> {
    let now_ticks = super::tcp_current_ticks()?;
    let max_connections = unsafe { addr_of!(SERVER_MAX_CONNECTIONS).read() };
    for slot in 0..max_connections {
        if connection(slot).state == TcpState::Closed {
            if connection(slot).server_side {
                report_success(slot);
            }
            continue;
        }
        {
            let peer = connection_mut(slot);
            peer.polls = peer.polls.wrapping_add(1);
            if let Some(failure) = peer.failure {
                log_slot_failure(slot, failure);
                *peer = TcpControlBlock::new();
                note_server_activity();
                continue;
            }
            let idle_expired =
                now_ticks.saturating_sub(peer.last_activity_ticks) >= TCP_SERVER_IDLE_TIMEOUT_TICKS;
            if !peer.pending
                && !peer.persist_timer.is_armed()
                && peer.peer_window != 0
                && (receive_window(peer) != 0 || peer.peer_fin)
                && idle_expired
            {
                log_slot_failure(slot, TcpFailure::Timeout);
                *peer = TcpControlBlock::new();
                note_server_activity();
                continue;
            }
            let oldest_data = peer
                .send_window
                .segment(0)
                .is_some_and(|segment| segment.length != 0);
            let unsent_echo =
                peer.application_length != 0 && peer.server_echo_offset < peer.application_length;
            let fin_waiting_for_window =
                peer.application_length != 0 && server_fin_waiting_for_window(peer);
            if peer.peer_window == 0 && (oldest_data || unsent_echo || fin_waiting_for_window) {
                let initial_interval = peer.retransmission_timer.rto_ticks();
                peer.persist_timer.arm(now_ticks, initial_interval);
            } else if peer.peer_window != 0 {
                if peer.persist_timer.is_armed() {
                    peer.persist_timer.reset();
                    if peer.pending {
                        peer.retransmission_timer.restart(now_ticks);
                        peer.retries = 0;
                    }
                }
            } else {
                peer.persist_timer.reset();
            }
        }

        let retry = {
            let peer = connection(slot);
            let oldest_segment = peer.send_window.segment(0);
            let oldest_data = oldest_segment.is_some_and(|segment| segment.length != 0);
            let persist_probe_outstanding = oldest_segment.is_some_and(|segment| {
                segment.length != 0 && peer.persist_probe_sequence == Some(segment.sequence)
            });
            if peer.peer_window == 0 && peer.pending && oldest_data && persist_probe_outstanding {
                if peer.persist_timer.probe_due(now_ticks) {
                    let peer = connection_mut(slot);
                    let interval = peer.persist_timer.interval_ticks() as u32;
                    peer.persist_timer.record_probe(now_ticks);
                    let segment = peer.send_window.segment(0).unwrap();
                    Some(Ok((true, 0, segment.flags, segment.sequence, interval, 0)))
                } else {
                    None
                }
            } else if peer.pending
                && !persist_probe_outstanding
                && peer.retransmission_timer.is_due(now_ticks)
            {
                if peer.retries >= retransmission_limit(peer) {
                    Some(Err(TcpFailure::Timeout))
                } else {
                    let retry_count = peer.retries + 1;
                    let peer = connection_mut(slot);
                    peer.retries = retry_count;
                    let interval = peer.retransmission_timer.rto_ticks() as u32;
                    peer.retransmission_timer.on_timeout(now_ticks);
                    let flags = peer
                        .send_window
                        .segment(0)
                        .map_or(0, |segment| segment.flags);
                    let sequence = peer
                        .send_window
                        .segment(0)
                        .map_or(peer.send_unacknowledged, |segment| segment.sequence);
                    let flight_size = peer.send_window.data_bytes_in_flight();
                    if flight_size != 0 {
                        peer.congestion.retransmission_timeout(flight_size);
                        peer.fast_retransmit.record_timeout(
                            peer.send_unacknowledged,
                            peer.peer_window,
                            peer.send_next,
                        );
                    }
                    Some(Ok((
                        false,
                        retry_count,
                        flags,
                        sequence,
                        interval,
                        flight_size,
                    )))
                }
            } else {
                None
            }
        };
        if let Some(retry) = retry {
            match retry {
                Err(failure) => {
                    log_slot_failure(slot, failure);
                    *connection_mut(slot) = TcpControlBlock::new();
                    note_server_activity();
                    continue;
                }
                Ok((true, _, _, sequence, interval, _)) => {
                    crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_PERSIST_PROBE slot=");
                    crate::serial_write_u32(slot as u32);
                    crate::serial_write(b" seq=");
                    crate::serial_write_u32(sequence);
                    crate::serial_write(b" interval_ticks=");
                    crate::serial_write_u32(interval as u32);
                    crate::serial_write(b"\r\n");
                    send_window_probe(slot, 0)?;
                }
                Ok((false, retry_count, flags, _, interval, flight_size)) => {
                    crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_RETRANSMIT slot=");
                    crate::serial_write_u32(slot as u32);
                    crate::serial_write(b" retry=");
                    crate::serial_write_u32(retry_count as u32);
                    crate::serial_write(b" flags=");
                    crate::serial_write_u32(flags as u32);
                    crate::serial_write(b" interval_ticks=");
                    crate::serial_write_u32(interval as u32);
                    crate::serial_write(b" next_rto_ticks=");
                    crate::serial_write_u32(
                        connection(slot).retransmission_timer.rto_ticks() as u32
                    );
                    crate::serial_write(b"\r\n");
                    if flight_size != 0 {
                        super::tcp_report_congestion(
                            b"server",
                            Some(slot),
                            b"rto",
                            connection(slot),
                            flight_size,
                        );
                    }
                    send_window_segment(slot, 0)?;
                }
            }
        }

        let report_rx = {
            let peer = connection(slot);
            peer.message_ready && !peer.server_rx_reported
        };
        if report_rx {
            let consumed = connection(slot).received_length;
            {
                let peer = connection_mut(slot);
                peer.server_rx_reported = true;
                peer.application_length = consumed;
                peer.application_payload[..consumed]
                    .copy_from_slice(&peer.received_payload[..consumed]);
                peer.receive_reassembly
                    .consume_prefix(
                        consumed,
                        &mut peer.received_payload,
                        tcp::MAX_SHELL_STREAM_BYTES,
                        &mut peer.receive_next,
                        &mut peer.received_length,
                        peer.peer_fin,
                    )
                    .map_err(|_| TcpFailure::Protocol)?;
                peer.message_ready = false;
            }
            crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_RX bytes=");
            crate::serial_write_u32(consumed as u32);
            crate::serial_write(b" checksum=valid sequence=contiguous slot=");
            crate::serial_write_u32(slot as u32);
            crate::serial_write(b"\r\n");
            send_ack_for(slot)?;
            let peer = connection(slot);
            crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_WINDOW_UPDATE consumed=");
            crate::serial_write_u32(consumed as u32);
            crate::serial_write(b" advertised=");
            crate::serial_write_u32(receive_window(peer) as u32);
            crate::serial_write(b" ack=");
            crate::serial_write_u32(peer.receive_next);
            crate::serial_write(b"\r\n");
        }

        loop {
            let next_segment = {
                let peer = connection(slot);
                if peer.application_length == 0
                    || peer.server_echo_offset >= peer.application_length
                    || !matches!(peer.state, TcpState::Established | TcpState::CloseWait)
                    || peer.send_window.available_slots() == 0
                {
                    None
                } else {
                    let window_bytes = super::tcp_send_window_available(peer);
                    let available = peer
                        .application_length
                        .saturating_sub(peer.server_echo_offset);
                    let persist_probe = peer.peer_window == 0
                        && window_bytes == 0
                        && peer.send_window.is_empty()
                        && peer.persist_timer.probe_due(now_ticks);
                    let persist_interval = if persist_probe {
                        peer.persist_timer.interval_ticks()
                    } else {
                        0
                    };
                    let length = if persist_probe {
                        1
                    } else {
                        super::tcp_send_segment_length(peer, window_bytes, available)
                    };
                    if length == 0 {
                        None
                    } else {
                        let start = peer.server_echo_offset;
                        let end = start + length;
                        let mut payload = [0u8; tcp::MSS_BYTES];
                        payload[..length].copy_from_slice(&peer.application_payload[start..end]);
                        Some((
                            peer.send_window.len(),
                            end,
                            tcp::ACK
                                | if end == peer.application_length {
                                    tcp::PSH
                                } else {
                                    0
                                },
                            payload,
                            length,
                            persist_probe,
                            persist_interval,
                        ))
                    }
                }
            };
            let Some((index, end, flags, payload, length, persist_probe, persist_interval)) =
                next_segment
            else {
                break;
            };
            if persist_probe {
                connection_mut(slot).persist_timer.record_probe(now_ticks);
                crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_PERSIST_PROBE slot=");
                crate::serial_write_u32(slot as u32);
                crate::serial_write(b" seq=");
                crate::serial_write_u32(connection(slot).send_next);
                crate::serial_write(b" interval_ticks=");
                crate::serial_write_u32(persist_interval as u32);
                crate::serial_write(b"\r\n");
            }
            queue_pending(slot, flags, &payload[..length])?;
            if persist_probe {
                let sequence = connection(slot)
                    .send_window
                    .segment(index)
                    .unwrap()
                    .sequence;
                connection_mut(slot).persist_probe_sequence = Some(sequence);
            }
            connection_mut(slot).server_echo_offset = end;
            connection_mut(slot).server_echo_segments += 1;
            connection_mut(slot).server_tx_bytes += length;
            if persist_probe {
                send_window_probe(slot, index)?;
            } else {
                send_window_segment(slot, index)?;
            }
            super::tcp_report_congestion(
                b"server",
                Some(slot),
                b"new_data",
                connection(slot),
                length,
            );
        }

        let release_request = {
            let peer = connection(slot);
            peer.application_length != 0
                && peer.server_echo_offset >= peer.application_length
                && !peer.pending
                && peer.send_window.is_empty()
                && peer.peer_window != 0
                && !peer.peer_fin
        };
        if release_request {
            let peer = connection_mut(slot);
            peer.application_length = 0;
            peer.server_echo_offset = 0;
            peer.server_rx_reported = false;
            peer.message_ready = false;
        }

        let finish_stream = {
            let peer = connection(slot);
            server_fin_waiting_for_window(peer) && super::tcp_send_window_available(peer) != 0
        };
        let fin_wait_probe = {
            let peer = connection(slot);
            if peer.peer_window == 0
                && peer.application_length != 0
                && server_fin_waiting_for_window(peer)
                && peer.persist_timer.probe_due(now_ticks)
            {
                Some((
                    peer.send_next.wrapping_sub(1),
                    peer.receive_next,
                    receive_window(peer),
                    peer.application_payload[peer.application_length - 1],
                    peer.persist_timer.interval_ticks(),
                ))
            } else {
                None
            }
        };
        if let Some((sequence, acknowledgement, window, last_byte, interval)) = fin_wait_probe {
            connection_mut(slot).persist_timer.record_probe(now_ticks);
            crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_FIN_PERSIST_PROBE slot=");
            crate::serial_write_u32(slot as u32);
            crate::serial_write(b" seq=");
            crate::serial_write_u32(sequence);
            crate::serial_write(b" interval_ticks=");
            crate::serial_write_u32(interval as u32);
            crate::serial_write(b"\r\n");
            send_packet(
                slot,
                sequence,
                acknowledgement,
                tcp::ACK,
                window,
                &[last_byte],
            )?;
        }
        if finish_stream {
            let report_tx = !connection(slot).server_tx_reported;
            if report_tx {
                let peer = connection_mut(slot);
                peer.server_tx_reported = true;
                crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_TX bytes=");
                crate::serial_write_u32(peer.server_tx_bytes as u32);
                crate::serial_write(b" segments=");
                crate::serial_write_u32(peer.server_echo_segments as u32);
                crate::serial_write(b" mss=64 acknowledged=all slot=");
                crate::serial_write_u32(slot as u32);
                crate::serial_write(b"\r\n");
            }
            connection_mut(slot).state = TcpState::LastAck;
            queue_pending(slot, tcp::FIN | tcp::ACK, &[])?;
            send_pending(slot)?;
        }

        if connection(slot).state == TcpState::Closed {
            report_success(slot);
        }
    }
    Ok(())
}

fn server_fin_waiting_for_window(peer: &TcpControlBlock) -> bool {
    peer.peer_fin
        && !peer.pending
        && peer.send_window.is_empty()
        && peer.server_echo_offset >= peer.application_length
        && peer.received_length == 0
        && peer
            .receive_reassembly
            .buffered_bytes(tcp::MAX_SHELL_STREAM_BYTES)
            == 0
        && peer.send_window.available_slots() != 0
        && matches!(peer.state, TcpState::Established | TcpState::CloseWait)
}

fn retransmission_limit(peer: &TcpControlBlock) -> u8 {
    if peer
        .send_window
        .last_flags()
        .is_some_and(|flags| flags & tcp::FIN != 0)
    {
        TCP_SERVER_FIN_MAX_RETRANSMISSIONS
    } else {
        tcp::MAX_RETRANSMISSIONS
    }
}

fn has_incomplete_receive(peer: &TcpControlBlock) -> bool {
    peer.state != TcpState::Closed
        && !peer.peer_fin
        && (peer.application_length != 0
            || peer.message_ready
            || peer.received_length != 0
            || peer
                .receive_reassembly
                .buffered_bytes(tcp::MAX_SHELL_STREAM_BYTES)
                != 0)
}

fn server_retry_wait_ticks() -> u64 {
    let mut lifetime = tcp::MAX_RETRY_LIFETIME_TICKS;
    let limit = unsafe { addr_of!(SERVER_MAX_CONNECTIONS).read() };
    for slot in 0..limit {
        let peer = connection(slot);
        if peer.pending && peer.retransmission_timer.is_armed() {
            lifetime = lifetime.max(tcp::retry_lifetime_ticks(
                peer.retransmission_timer.rto_ticks(),
                peer.retries,
                retransmission_limit(peer),
            ));
        }
    }
    lifetime
}

fn report_success(slot: usize) {
    let (byte_count, payload_length, peer_ip, peer_port, payload) = {
        let peer = connection(slot);
        let payload_length = peer.application_length;
        let mut payload = [0u8; tcp::MAX_SHELL_STREAM_BYTES];
        payload[..payload_length].copy_from_slice(&peer.application_payload[..payload_length]);
        (
            peer.server_tx_bytes,
            payload_length,
            peer.remote_ip,
            peer.remote_port,
            payload,
        )
    };
    crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_SUCCESS bytes=");
    crate::serial_write_u32(byte_count as u32);
    crate::serial_write(b" close=fin_ack_fin_ack slot=");
    crate::serial_write_u32(slot as u32);
    crate::serial_write(b" peer=");
    super::write_ipv4(peer_ip);
    crate::serial_write(b" peer_port=");
    crate::serial_write_u32(peer_port as u32);
    crate::serial_write(b"\r\n");
    crate::console_write(b"TCP server echoed: ");
    crate::console_write(&payload[..payload_length]);
    crate::console_write(b"\r\n");
    unsafe {
        let completed = addr_of!(SERVER_COMPLETED).read().wrapping_add(1);
        addr_of_mut!(SERVER_COMPLETED).write(completed);
    }
    *connection_mut(slot) = TcpControlBlock::new();
}

fn log_slot_failure(slot: usize, failure: TcpFailure) {
    let (peer_ip, peer_port, retries) = {
        let peer = connection(slot);
        (peer.remote_ip, peer.remote_port, peer.retries)
    };
    crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_SLOT_END slot=");
    crate::serial_write_u32(slot as u32);
    crate::serial_write(b" peer=");
    super::write_ipv4(peer_ip);
    crate::serial_write(b" peer_port=");
    crate::serial_write_u32(peer_port as u32);
    crate::serial_write(b" reason=");
    write_failure(failure);
    crate::serial_write(b" retries=");
    crate::serial_write_u32(retries as u32);
    crate::serial_write(b"\r\n");
}

fn write_failure(failure: TcpFailure) {
    match failure {
        TcpFailure::Refused => crate::serial_write(b"refused"),
        TcpFailure::Reset => crate::serial_write(b"reset"),
        TcpFailure::Timeout => crate::serial_write(b"timeout"),
        TcpFailure::Protocol => crate::serial_write(b"protocol"),
        TcpFailure::Io => crate::serial_write(b"io"),
    }
}

fn queue_pending(slot: usize, flags: u8, payload: &[u8]) -> Result<(), TcpFailure> {
    if payload.len() > tcp::MSS_BYTES {
        return Err(TcpFailure::Protocol);
    }
    let peer = connection_mut(slot);
    if peer.state == TcpState::Closed || peer.send_window.available_slots() == 0 {
        return Err(TcpFailure::Protocol);
    }
    let was_empty = peer.send_window.is_empty();
    let sequence = peer.send_next;
    peer.send_window
        .queue(sequence, flags, payload)
        .map_err(|_| TcpFailure::Protocol)?;
    let consumed =
        payload.len() as u32 + u32::from(flags & tcp::SYN != 0) + u32::from(flags & tcp::FIN != 0);
    peer.pending = true;
    peer.send_next = peer.send_next.wrapping_add(consumed);
    if was_empty {
        peer.retries = 0;
    }
    Ok(())
}

fn send_pending(slot: usize) -> Result<(), TcpFailure> {
    let count = connection(slot).send_window.len();
    if count == 0 {
        return Err(TcpFailure::Protocol);
    }
    for index in 0..count {
        send_window_segment(slot, index)?;
    }
    Ok(())
}

fn send_window_segment(slot: usize, index: usize) -> Result<(), TcpFailure> {
    send_window_segment_with_rtt(slot, index, true)
}

fn send_window_probe(slot: usize, index: usize) -> Result<(), TcpFailure> {
    send_window_segment_with_rtt(slot, index, false)
}

fn send_window_segment_with_rtt(
    slot: usize,
    index: usize,
    rtt_sample_eligible: bool,
) -> Result<(), TcpFailure> {
    let (segment, acknowledgement, window, arm_rto) = {
        let peer = connection(slot);
        let segment = peer
            .send_window
            .segment(index)
            .ok_or(TcpFailure::Protocol)?;
        let arm_rto = tcp::should_arm_retransmission_timer(segment.flags, peer.peer_window);
        (
            segment,
            if segment.flags & tcp::ACK != 0 {
                peer.receive_next
            } else {
                0
            },
            receive_window(peer),
            arm_rto,
        )
    };
    send_packet(
        slot,
        segment.sequence,
        acknowledgement,
        segment.flags,
        window,
        &segment.payload[..segment.length],
    )?;
    let now_ticks = super::tcp_current_ticks()?;
    let peer = connection_mut(slot);
    peer.send_window
        .mark_transmitted(index, now_ticks, rtt_sample_eligible)
        .map_err(|_| TcpFailure::Protocol)?;
    if arm_rto {
        peer.retransmission_timer.start_if_stopped(now_ticks);
    }
    Ok(())
}

fn send_ack_for(slot: usize) -> Result<(), TcpFailure> {
    let peer = connection(slot);
    send_packet(
        slot,
        peer.send_next,
        peer.receive_next,
        tcp::ACK,
        receive_window(peer),
        &[],
    )
}

fn receive_window(peer: &TcpControlBlock) -> u16 {
    tcp::advertised_receive_window(tcp::MAX_SHELL_STREAM_BYTES, peer.received_length)
}

fn sequence_segment_in_receive_window(
    segment: tcp::Segment<'_>,
    receive_next: u32,
    window: u16,
) -> bool {
    let sequence_length = segment.payload.len() + usize::from(segment.flags & tcp::FIN != 0);
    tcp::sequence_segment_in_receive_window(segment.sequence, sequence_length, receive_next, window)
        || (segment.payload.is_empty()
            && segment.flags & tcp::FIN != 0
            && segment.sequence == receive_next)
}

fn reassemble_segment(
    peer: &mut TcpControlBlock,
    segment: tcp::Segment<'_>,
) -> Result<tcp::ReassemblyOutcome, tcp::ReassemblyError> {
    peer.receive_reassembly.process(
        segment.sequence,
        segment.payload,
        segment.flags,
        &mut peer.received_payload,
        tcp::MAX_SHELL_STREAM_BYTES,
        &mut peer.receive_next,
        &mut peer.received_length,
        &mut peer.peer_fin,
        &mut peer.message_ready,
    )
}

fn send_packet(
    slot: usize,
    sequence: u32,
    acknowledgement: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Result<(), TcpFailure> {
    let (local_ip, remote_ip, next_hop, local_port, remote_port) = {
        let peer = connection(slot);
        (
            peer.local_ip,
            peer.remote_ip,
            peer.next_hop,
            peer.local_port,
            peer.remote_port,
        )
    };
    let (local_mac, remote_mac) = {
        let stack = unsafe { super::network_stack_mut() };
        let Some(remote_mac) = stack.arp_lookup(next_hop) else {
            return Err(TcpFailure::Protocol);
        };
        (stack.local_mac(), remote_mac)
    };
    let output = unsafe { &mut *addr_of_mut!(super::TRANSMIT_BUFFER) };
    let tcp_start = network::ETHERNET_HEADER_BYTES + network::IPV4_HEADER_BYTES;
    output[..tcp_start].fill(0);
    let tcp_length = tcp::build_segment(
        local_ip,
        remote_ip,
        local_port,
        remote_port,
        sequence,
        acknowledgement,
        flags,
        window,
        payload,
        &mut output[tcp_start..],
    )
    .map_err(|_| TcpFailure::Protocol)?;
    let ip_length = network::IPV4_HEADER_BYTES + tcp_length;
    let frame_length =
        (network::ETHERNET_HEADER_BYTES + ip_length).max(network::MIN_ETHERNET_FRAME_BYTES);
    if frame_length > MAX_ETHERNET_FRAME_BYTES || ip_length > network::ETHERNET_MTU {
        return Err(TcpFailure::Protocol);
    }
    output[tcp_start + tcp_length..frame_length].fill(0);
    output[..6].copy_from_slice(&remote_mac);
    output[6..12].copy_from_slice(&local_mac);
    output[12..14].copy_from_slice(&network::ETHERNET_TYPE_IPV4.to_be_bytes());
    let ip =
        &mut output[network::ETHERNET_HEADER_BYTES..network::ETHERNET_HEADER_BYTES + ip_length];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_length as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&(sequence as u16).to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&local_ip);
    ip[16..20].copy_from_slice(&remote_ip);
    let checksum = network::internet_checksum(&ip[..network::IPV4_HEADER_BYTES]);
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());
    super::send_frame_fragmented(&output[..frame_length]).map_err(|error| {
        super::report_tcp_io_error(error);
        TcpFailure::Io
    })
}

fn send_reset(
    local_ip: [u8; 4],
    remote_ip: [u8; 4],
    local_mac: [u8; 6],
    remote_mac: [u8; 6],
    local_port: u16,
    remote_port: u16,
    received: tcp::Segment<'_>,
) -> Result<(), TcpFailure> {
    let Some((sequence, acknowledgement, flags)) = tcp::reset_response_fields(received) else {
        return Ok(());
    };
    let output = unsafe { &mut *addr_of_mut!(super::TRANSMIT_BUFFER) };
    let tcp_start = network::ETHERNET_HEADER_BYTES + network::IPV4_HEADER_BYTES;
    output[..tcp_start].fill(0);
    let tcp_length = tcp::build_segment(
        local_ip,
        remote_ip,
        local_port,
        remote_port,
        sequence,
        acknowledgement,
        flags,
        0,
        &[],
        &mut output[tcp_start..],
    )
    .map_err(|_| TcpFailure::Protocol)?;
    let ip_length = network::IPV4_HEADER_BYTES + tcp_length;
    let frame_length =
        (network::ETHERNET_HEADER_BYTES + ip_length).max(network::MIN_ETHERNET_FRAME_BYTES);
    if frame_length > MAX_ETHERNET_FRAME_BYTES || ip_length > network::ETHERNET_MTU {
        return Err(TcpFailure::Protocol);
    }
    output[tcp_start + tcp_length..frame_length].fill(0);
    output[..6].copy_from_slice(&remote_mac);
    output[6..12].copy_from_slice(&local_mac);
    output[12..14].copy_from_slice(&network::ETHERNET_TYPE_IPV4.to_be_bytes());
    let ip =
        &mut output[network::ETHERNET_HEADER_BYTES..network::ETHERNET_HEADER_BYTES + ip_length];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_length as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&0u16.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&local_ip);
    ip[16..20].copy_from_slice(&remote_ip);
    let checksum = network::internet_checksum(&ip[..network::IPV4_HEADER_BYTES]);
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());
    super::send_frame_fragmented(&output[..frame_length]).map_err(|error| {
        super::report_tcp_io_error(error);
        TcpFailure::Io
    })
}
