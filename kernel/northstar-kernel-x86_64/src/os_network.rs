//! Narrow OS_ROOT IPv4/ICMP/UDP service over the bounded interrupt-driven e1000 RX path.
//!
//! The stack, DMA-copy buffers, and one pending UDP datagram remain supervisor-owned.
//! Callers are serialized on this single-core kernel: the shell polls from its read
//! syscall, and network commands run synchronously in that same syscall context.

use core::mem::MaybeUninit;
use core::ptr::{addr_of, addr_of_mut};

use crate::dhcp::{self, MessageType};
use crate::dhcp_lifecycle::{self, Action as DhcpLifecycleAction, LeaseClock};
use crate::dns;
use crate::e1000::{self, DeviceInfo};
use crate::network::{self, FrameKind, NetworkStack, MAX_IPV4_ETHERNET_FRAME_BYTES};
use crate::tcp::{self, Segment as TcpSegment};

#[path = "tcp_server.rs"]
mod tcp_server;

const PING_POLL_LIMIT: usize = 2_000_000;
const ARP_RETRY_POLLS: usize = 250_000;
const MAX_ARP_REQUESTS: usize = 4;
const TCP_ARP_POLL_LIMIT: usize = 10_000_000;
const UDP_POLL_LIMIT: usize = 2_000_000;
const DHCP_POLL_LIMIT: usize = 2_000_000;
const DHCP_MAX_RETRIES: usize = 3;
const DNS_POLL_LIMIT: usize = 2_000_000;
const DNS_MAX_RETRIES: usize = 2;
const DNS_SERVER_PORT: u16 = 53;
const DNS_CLIENT_PORT: u16 = 53_000;
const MAX_UDP_COMMAND_BYTES: usize = 128;
const MAX_UDP_RECEIVE_BYTES: usize = 512;
const MAX_TCP_COMMAND_BYTES: usize = 640;
const TCP_CLOSE_POLL_LIMIT: u32 = 80_000_000;
const TCP_PERSIST_WAIT_TICKS: u64 = tcp::PERSIST_MAX_TICKS * 2;
const TCP_LOCAL_PORT_BASE: u16 = 49_152;
#[cfg(northstar_tcp_time_wait_test)]
const TCP_TIME_WAIT_TICKS: u64 = 600;
#[cfg(not(northstar_tcp_time_wait_test))]
const TCP_TIME_WAIT_TICKS: u64 = 6_000;
const USER_UDP_SEND_POLL_LIMIT: usize = 20_000_000;
const USER_UDP_POLL_LIMIT: usize = 20_000_000;
const USER_TCP_SOCKET_COUNT: usize = 2;
const USER_TCP_HANDLE_MAGIC: u64 = 0x4e53_0000_0000_0000;
const USER_TCP_HANDLE_GENERATION_MASK: u64 = 0x0000_00ff_ffff_ffff;
const USER_TCP_LISTENER_HANDLE_TAG: u64 = 0x80;
const USER_UDP_SOCKET_COUNT: usize = 2;
const USER_UDP_HANDLE_MAGIC: u64 = 0x4e55_0000_0000_0000;
const USER_UDP_HANDLE_GENERATION_MASK: u64 = 0x0000_00ff_ffff_ffff;
const USER_UDP_MAX_DATAGRAM_BYTES: usize = 512;
const PING_IDENTIFIER_PREFIX: u16 = 0x4e00;
const PING_PAYLOAD: &[u8; 16] = b"NORTHSTAR-PING!!";

pub const ERROR_NO_DEVICE: i64 = -19;
pub const ERROR_TIMEOUT: i64 = -110;
pub const ERROR_NETWORK_UNREACHABLE: i64 = -101;
pub const ERROR_IO: i64 = -5;
pub const ERROR_MESSAGE_TOO_LARGE: i64 = -90;
const ERROR_INVALID_ARGUMENT: i64 = -22;
const ERROR_BAD_ADDRESS: i64 = -14;
const ERROR_BAD_DESCRIPTOR: i64 = -9;
const ERROR_TOO_MANY_OPEN_FILES: i64 = -24;
const ERROR_TOO_LARGE: i64 = -7;
const ERROR_DHCP_REJECTED: i64 = -113;
const ERROR_DHCP_PROTOCOL: i64 = -71;
const ERROR_DHCP_ADDRESS: i64 = -99;
const ERROR_DNS_NO_SERVER: i64 = -6;
const ERROR_DNS_NAME_NOT_FOUND: i64 = -68;
const ERROR_DNS_PROTOCOL: i64 = -71;
const ERROR_CONNECTION_RESET: i64 = -104;
const ERROR_CONNECTION_REFUSED: i64 = -111;
pub const ERROR_ADDRESS_IN_USE: i64 = -98;
pub const ERROR_ADDRESS_NOT_AVAILABLE: i64 = -99;

static mut NETWORK_STACK: MaybeUninit<NetworkStack> = MaybeUninit::uninit();
static mut NETWORK_READY: bool = false;
static mut RECEIVE_BUFFER: [u8; MAX_IPV4_ETHERNET_FRAME_BYTES] = [0; MAX_IPV4_ETHERNET_FRAME_BYTES];
static mut TRANSMIT_BUFFER: [u8; MAX_IPV4_ETHERNET_FRAME_BYTES] =
    [0; MAX_IPV4_ETHERNET_FRAME_BYTES];
static mut IPV4_REASSEMBLER: network::Ipv4Reassembler = network::Ipv4Reassembler::new();
static mut PING_SEQUENCE: u16 = 0;
static mut DHCP_SEQUENCE: u32 = 0;
static mut DNS_SEQUENCE: u32 = 0;
static mut TCP_SEQUENCE: u16 = 0;
static mut DNS_SERVER: Option<[u8; 4]> = None;
pub const NETWORK_CONFIG_VERSION: u32 = 2;
pub const NETWORK_CONFIG_CONFIGURED: u32 = 1 << 0;
pub const NETWORK_CONFIG_HAS_GATEWAY: u32 = 1 << 1;
pub const NETWORK_CONFIG_HAS_DNS: u32 = 1 << 2;
pub const NETWORK_CONFIG_SOURCE_DHCP: u32 = 1 << 3;

/// Fixed CPL3 snapshot ABI. IPv4 values are network-order octets; absent
/// values and reserved bytes are zero. This record contains no kernel pointers.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetworkConfigSnapshot {
    pub version: u32,
    pub size_bytes: u32,
    pub flags: u32,
    pub ipv4_address: [u8; 4],
    pub subnet_mask: [u8; 4],
    pub prefix_length: u8,
    pub reserved: [u8; 3],
    pub default_gateway: [u8; 4],
    pub dns_server: [u8; 4],
    pub dhcp_server: [u8; 4],
    pub lease_seconds: u32,
    pub lease_seconds_remaining: u32,
    pub dhcp_state: u32,
}

impl NetworkConfigSnapshot {
    const SIZE_BYTES: u32 = 48;

    const fn unconfigured() -> Self {
        Self {
            version: NETWORK_CONFIG_VERSION,
            size_bytes: Self::SIZE_BYTES,
            flags: 0,
            ipv4_address: [0; 4],
            subnet_mask: [0; 4],
            prefix_length: 0,
            reserved: [0; 3],
            default_gateway: [0; 4],
            dns_server: [0; 4],
            dhcp_server: [0; 4],
            lease_seconds: 0,
            lease_seconds_remaining: 0,
            dhcp_state: dhcp_lifecycle::State::Unconfigured as u32,
        }
    }

    fn from_lease(lease: DhcpLease, state: dhcp_lifecycle::State, remaining: u32) -> Self {
        let mut flags = NETWORK_CONFIG_CONFIGURED | NETWORK_CONFIG_SOURCE_DHCP;
        if lease.gateway.is_some() {
            flags |= NETWORK_CONFIG_HAS_GATEWAY;
        }
        if lease.dns_server.is_some() {
            flags |= NETWORK_CONFIG_HAS_DNS;
        }
        Self {
            version: NETWORK_CONFIG_VERSION,
            size_bytes: Self::SIZE_BYTES,
            flags,
            ipv4_address: lease.address,
            subnet_mask: lease.netmask,
            prefix_length: lease.prefix_length,
            reserved: [0; 3],
            default_gateway: lease.gateway.unwrap_or([0; 4]),
            dns_server: lease.dns_server.unwrap_or([0; 4]),
            dhcp_server: lease.dhcp_server,
            lease_seconds: lease.lease_seconds,
            lease_seconds_remaining: remaining,
            dhcp_state: state as u32,
        }
    }

    fn expired(lease_seconds: u32) -> Self {
        Self {
            lease_seconds,
            dhcp_state: dhcp_lifecycle::State::Expired as u32,
            ..Self::unconfigured()
        }
    }
}

const _: [(); 48] = [(); core::mem::size_of::<NetworkConfigSnapshot>()];
static mut NETWORK_CONFIG: NetworkConfigSnapshot = NetworkConfigSnapshot::unconfigured();
static mut DHCP_LEASE: Option<DhcpLease> = None;
static mut DHCP_LIFECYCLE: LeaseClock = LeaseClock::new();
static mut DHCP_RENEWAL_XID: u32 = 0;
static mut DHCP_LAST_LEASE_SECONDS: u32 = 0;
static mut DNS_QUERY_ACTIVE: bool = false;
static mut DNS_QUERY_SERVER: [u8; 4] = [0; 4];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TcpState {
    Closed,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TcpFailure {
    Refused,
    Reset,
    Timeout,
    Protocol,
    Io,
}

/// One kernel-owned client connection. It is used only by the authorized OS_ROOT
/// shell syscall; user memory is copied into these fixed buffers and never retained.
#[derive(Clone, Copy)]
pub(super) struct TcpControlBlock {
    state: TcpState,
    server_side: bool,
    initial_sequence: u32,
    local_ip: [u8; 4],
    remote_ip: [u8; 4],
    next_hop: [u8; 4],
    local_port: u16,
    remote_port: u16,
    send_unacknowledged: u32,
    send_next: u32,
    receive_next: u32,
    receive_reassembly: tcp::ReceiveReassembly,
    peer_window: u16,
    peer_window_update: tcp::WindowUpdate,
    persist_timer: tcp::PersistTimer,
    retransmission_timer: tcp::RetransmissionTimer,
    persist_probe_sequence: Option<u32>,
    last_sent_byte: Option<u8>,
    send_window: tcp::SendWindow,
    fast_retransmit: tcp::FastRetransmit,
    congestion: tcp::CongestionControl,
    pending: bool,
    retries: u8,
    polls: u32,
    application_length: usize,
    application_payload: [u8; tcp::MAX_SHELL_STREAM_BYTES],
    received_length: usize,
    received_payload: [u8; tcp::MAX_SHELL_STREAM_BYTES],
    message_ready: bool,
    peer_fin: bool,
    server_echo_offset: usize,
    server_echo_segments: usize,
    server_tx_bytes: usize,
    server_rx_reported: bool,
    server_tx_reported: bool,
    last_activity_poll: u32,
    last_activity_ticks: u64,
    peer_activity_generation: u32,
    failure: Option<TcpFailure>,
}

impl TcpControlBlock {
    const fn new() -> Self {
        Self {
            state: TcpState::Closed,
            server_side: false,
            initial_sequence: 0,
            local_ip: [0; 4],
            remote_ip: [0; 4],
            next_hop: [0; 4],
            local_port: 0,
            remote_port: 0,
            send_unacknowledged: 0,
            send_next: 0,
            receive_next: 0,
            receive_reassembly: tcp::ReceiveReassembly::new(),
            peer_window: 0,
            peer_window_update: tcp::WindowUpdate::new(),
            persist_timer: tcp::PersistTimer::new(),
            retransmission_timer: tcp::RetransmissionTimer::new(),
            persist_probe_sequence: None,
            last_sent_byte: None,
            send_window: tcp::SendWindow::new(),
            fast_retransmit: tcp::FastRetransmit::new(),
            congestion: tcp::CongestionControl::new(),
            pending: false,
            retries: 0,
            polls: 0,
            application_length: 0,
            application_payload: [0; tcp::MAX_SHELL_STREAM_BYTES],
            received_length: 0,
            received_payload: [0; tcp::MAX_SHELL_STREAM_BYTES],
            message_ready: false,
            peer_fin: false,
            server_echo_offset: 0,
            server_echo_segments: 0,
            server_tx_bytes: 0,
            server_rx_reported: false,
            server_tx_reported: false,
            last_activity_poll: 0,
            last_activity_ticks: 0,
            peer_activity_generation: 0,
            failure: None,
        }
    }
}

static mut TCP_CONNECTION: TcpControlBlock = TcpControlBlock::new();
static mut TCP_ACTIVE_USER_SLOT: Option<usize> = None;

#[derive(Clone, Copy)]
struct TcpActivation {
    connection: TcpControlBlock,
    active_user_slot: Option<usize>,
}

struct UserTcpSocket {
    owner_task: u32,
    handle: u64,
    generation: u64,
    in_use: bool,
    send_closed: bool,
    received_total: usize,
    connection: TcpControlBlock,
    received_payload: [u8; tcp::MAX_STREAM_BYTES],
}

impl UserTcpSocket {
    const fn new() -> Self {
        Self {
            owner_task: 0,
            handle: 0,
            generation: 0,
            in_use: false,
            send_closed: false,
            received_total: 0,
            connection: TcpControlBlock::new(),
            received_payload: [0; tcp::MAX_STREAM_BYTES],
        }
    }
}

#[derive(Clone, Copy)]
struct TcpTimeWait {
    in_use: bool,
    local_ip: [u8; 4],
    remote_ip: [u8; 4],
    next_hop: [u8; 4],
    local_port: u16,
    remote_port: u16,
    send_next: u32,
    receive_next: u32,
    expires_at: u64,
}

impl TcpTimeWait {
    const fn new() -> Self {
        Self {
            in_use: false,
            local_ip: [0; 4],
            remote_ip: [0; 4],
            next_hop: [0; 4],
            local_port: 0,
            remote_port: 0,
            send_next: 0,
            receive_next: 0,
            expires_at: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct UserTcpListener {
    owner_task: u32,
    handle: u64,
    generation: u64,
    port: u16,
    in_use: bool,
    listening: bool,
}

impl UserTcpListener {
    const fn new() -> Self {
        Self {
            owner_task: 0,
            handle: 0,
            generation: 0,
            port: 0,
            in_use: false,
            listening: false,
        }
    }
}

static mut USER_TCP_SOCKETS: [UserTcpSocket; USER_TCP_SOCKET_COUNT] =
    [UserTcpSocket::new(), UserTcpSocket::new()];
static mut TCP_TIME_WAIT: [TcpTimeWait; USER_TCP_SOCKET_COUNT] =
    [TcpTimeWait::new(), TcpTimeWait::new()];
static mut USER_TCP_LISTENER: UserTcpListener = UserTcpListener::new();

fn user_tcp_socket_reset(index: usize, generation: u64) {
    let socket = user_tcp_socket_mut(index);
    socket.owner_task = 0;
    socket.handle = 0;
    socket.generation = generation;
    socket.in_use = false;
    socket.send_closed = false;
    socket.received_total = 0;
    socket.connection = TcpControlBlock::new();
    socket.received_payload.fill(0);
}

#[derive(Clone, Copy)]
struct UserUdpSocket {
    owner_task: u32,
    handle: u64,
    generation: u64,
    in_use: bool,
    bound: bool,
    local_ip: [u8; 4],
    local_port: u16,
    datagram_ready: bool,
    source_ip: [u8; 4],
    source_port: u16,
    datagram_length: usize,
    datagram_stored_length: usize,
    datagram_payload: [u8; USER_UDP_MAX_DATAGRAM_BYTES],
}

impl UserUdpSocket {
    const fn new() -> Self {
        Self {
            owner_task: 0,
            handle: 0,
            generation: 0,
            in_use: false,
            bound: false,
            local_ip: [0; 4],
            local_port: 0,
            datagram_ready: false,
            source_ip: [0; 4],
            source_port: 0,
            datagram_length: 0,
            datagram_stored_length: 0,
            datagram_payload: [0; USER_UDP_MAX_DATAGRAM_BYTES],
        }
    }
}

static mut USER_UDP_SOCKETS: [UserUdpSocket; USER_UDP_SOCKET_COUNT] =
    [UserUdpSocket::new(), UserUdpSocket::new()];

struct PendingUdpDatagram {
    ready: bool,
    source_ip: [u8; 4],
    source_port: u16,
    destination_port: u16,
    length: usize,
    payload: [u8; USER_UDP_MAX_DATAGRAM_BYTES],
}

static mut PENDING_UDP: PendingUdpDatagram = PendingUdpDatagram {
    ready: false,
    source_ip: [0; 4],
    source_port: 0,
    destination_port: 0,
    length: 0,
    payload: [0; USER_UDP_MAX_DATAGRAM_BYTES],
};

/// Configure an RFC 5737 documentation-space address before DHCP installs a default route.
/// QEMU's paired integration MACs use .1 and .2; all other NICs default to .1.
pub fn initialize(result: &Result<Option<DeviceInfo>, e1000::Error>) {
    match result {
        Ok(Some(info)) => {
            let local_ip = if info.mac[..5] == [0x52, 0x54, 0x00, 0x12, 0x34] {
                match info.mac[5] {
                    2 => [192, 0, 2, 2],
                    3 => [192, 0, 2, 3],
                    _ => [192, 0, 2, 1],
                }
            } else {
                [192, 0, 2, 1]
            };
            unsafe {
                addr_of_mut!(NETWORK_STACK)
                    .write(MaybeUninit::new(NetworkStack::new(info.mac, local_ip)));
                addr_of_mut!(NETWORK_READY).write(true);
            }
            crate::serial_write(b"NORTHSTAR_NET_OS_READY device=e1000 ipv4=");
            write_ipv4(local_ip);
            crate::serial_write(
                b" prefix=24 routing=dhcp_default_gateway dhcp=client protocols=arp,ipv4,icmpv4,udp,tcp\r\n",
            );
        }
        Ok(None) => {
            crate::serial_write(b"NORTHSTAR_NET_OS_UNAVAILABLE reason=no_device\r\n");
        }
        Err(error) => {
            crate::serial_write(b"NORTHSTAR_NET_OS_UNAVAILABLE reason=e1000_init_");
            crate::serial_write(e1000::error_name(*error));
            crate::serial_write(b"\r\n");
        }
    }
}

/// Use the same 100 Hz timer interrupt count that drives kernel scheduling. TSC
/// calibration is unreliable under QEMU TCG, where emulated cycles can advance
/// much faster than wall-clock time and expire leases before renewal completes.
pub fn initialize_monotonic_clock() -> bool {
    crate::serial_write(b"NORTHSTAR_NET_DHCP_CLOCK_READY source=timer_irq hz=100\r\n");
    true
}

fn monotonic_ticks() -> Option<u64> {
    Some(unsafe { crate::kernel_mut().timer_ticks() })
}

pub(super) fn tcp_current_ticks() -> Result<u64, TcpFailure> {
    monotonic_ticks().ok_or(TcpFailure::Io)
}

fn next_dhcp_transaction_id(mac: [u8; 6]) -> u32 {
    unsafe {
        let sequence = addr_of!(DHCP_SEQUENCE).read().wrapping_add(1);
        addr_of_mut!(DHCP_SEQUENCE).write(sequence);
        (u32::from_be_bytes(mac[..4].try_into().unwrap())
            ^ u16::from_be_bytes([mac[4], mac[5]]) as u32
            ^ 0x4e53_0000)
            .wrapping_add(sequence)
    }
}

fn install_dhcp_lease(lease: DhcpLease, now_ticks: u64) -> bool {
    let bound = unsafe {
        network_stack_mut().configure_ipv4(lease.address, lease.netmask, lease.gateway);
        addr_of_mut!(DNS_SERVER).write(lease.dns_server);
        addr_of_mut!(DHCP_LEASE).write(Some(lease));
        addr_of_mut!(DHCP_LAST_LEASE_SECONDS).write(lease.lease_seconds);
        addr_of_mut!(DHCP_RENEWAL_XID).write(0);
        (&mut *addr_of_mut!(DHCP_LIFECYCLE)).bind(
            now_ticks,
            lease.lease_seconds,
            lease.renewal_seconds,
            lease.rebinding_seconds,
        )
    };
    if bound {
        refresh_network_config(now_ticks);
    }
    bound
}

fn refresh_network_config(now_ticks: u64) {
    let lifecycle = unsafe { addr_of!(DHCP_LIFECYCLE).read() };
    let lease = unsafe { addr_of!(DHCP_LEASE).read() };
    let snapshot = match (lifecycle.state(), lease) {
        (dhcp_lifecycle::State::Bound, Some(lease))
        | (dhcp_lifecycle::State::Renewing, Some(lease))
        | (dhcp_lifecycle::State::Rebinding, Some(lease)) => NetworkConfigSnapshot::from_lease(
            lease,
            lifecycle.state(),
            lifecycle.remaining_seconds(now_ticks),
        ),
        (dhcp_lifecycle::State::Expired, _) => {
            NetworkConfigSnapshot::expired(unsafe { addr_of!(DHCP_LAST_LEASE_SECONDS).read() })
        }
        _ => NetworkConfigSnapshot::unconfigured(),
    };
    unsafe { addr_of_mut!(NETWORK_CONFIG).write(snapshot) };
}

fn revoke_dhcp_lease(reason: &[u8]) {
    let last_lease_seconds = unsafe { addr_of!(DHCP_LAST_LEASE_SECONDS).read() };
    unsafe {
        (&mut *addr_of_mut!(DHCP_LIFECYCLE)).mark_expired();
        addr_of_mut!(DHCP_LEASE).write(None);
        addr_of_mut!(DHCP_RENEWAL_XID).write(0);
        addr_of_mut!(DNS_SERVER).write(None);
        network_stack_mut().clear_ipv4();
        addr_of_mut!(NETWORK_CONFIG).write(NetworkConfigSnapshot::expired(last_lease_seconds));
    }
    crate::serial_write(b"NORTHSTAR_NET_DHCP_LEASE_EXPIRED reason=");
    crate::serial_write(reason);
    crate::serial_write(b"\r\n");
}

/// Perform at most one DHCP lifecycle action. This runs only in OS_ROOT network
/// syscall/pump context; IRQ handlers never perform network I/O or touch leases.
fn service_dhcp_lifecycle() {
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        return;
    }
    let Some(now_ticks) = monotonic_ticks() else {
        return;
    };
    let old_state = unsafe { addr_of!(DHCP_LIFECYCLE).read().state() };
    let action = unsafe { (&mut *addr_of_mut!(DHCP_LIFECYCLE)).step(now_ticks) };
    let state = unsafe { addr_of!(DHCP_LIFECYCLE).read().state() };
    if old_state == dhcp_lifecycle::State::Bound && state == dhcp_lifecycle::State::Renewing {
        let mac = unsafe { network_stack_mut().local_mac() };
        unsafe { addr_of_mut!(DHCP_RENEWAL_XID).write(next_dhcp_transaction_id(mac)) };
        crate::serial_write(b"NORTHSTAR_NET_DHCP_T1_RENEWING\r\n");
    } else if old_state == dhcp_lifecycle::State::Renewing
        && state == dhcp_lifecycle::State::Rebinding
    {
        crate::serial_write(b"NORTHSTAR_NET_DHCP_T2_REBINDING\r\n");
    }
    match action {
        DhcpLifecycleAction::None => {}
        DhcpLifecycleAction::SendRenewal => send_dhcp_lifecycle_request(false),
        DhcpLifecycleAction::SendRebind => send_dhcp_lifecycle_request(true),
        DhcpLifecycleAction::Expire => revoke_dhcp_lease(b"lease_expired"),
    }
    refresh_network_config(now_ticks);
}

fn send_dhcp_lifecycle_request(rebinding: bool) {
    let Some(lease) = (unsafe { addr_of!(DHCP_LEASE).read() }) else {
        return;
    };
    let xid = unsafe { addr_of!(DHCP_RENEWAL_XID).read() };
    let mac = unsafe { network_stack_mut().local_mac() };
    let mut payload = [0u8; dhcp::DHCP_PACKET_BYTES];
    if dhcp::build_lease_request(&mut payload, xid, mac, lease.address, rebinding).is_err() {
        report_dhcp_ignore(b"lease_request_build_failed");
        return;
    }

    let frame_length = if rebinding {
        unsafe {
            network_stack_mut()
                .build_dhcp_rebind_datagram(&payload, &mut *addr_of_mut!(TRANSMIT_BUFFER))
        }
    } else {
        let next_hop = match unsafe { network_stack_mut().route_next_hop(lease.dhcp_server) } {
            Ok(next_hop) => next_hop,
            Err(_) => {
                crate::serial_write(b"NORTHSTAR_NET_DHCP_RENEW_DEFER reason=no_route server=");
                write_ipv4(lease.dhcp_server);
                crate::serial_write(b"\r\n");
                return;
            }
        };
        if unsafe { network_stack_mut().arp_lookup(next_hop).is_none() } {
            let arp_length = match unsafe {
                network_stack_mut().build_arp_request(next_hop, &mut *addr_of_mut!(TRANSMIT_BUFFER))
            } {
                Ok(length) => length,
                Err(_) => return,
            };
            if let Err(error) =
                unsafe { send_frame_fragmented(&(&*addr_of!(TRANSMIT_BUFFER))[..arp_length]) }
            {
                report_udp_io_error(error);
            } else {
                crate::serial_write(b"NORTHSTAR_NET_DHCP_RENEW_ARP next_hop=");
                write_ipv4(next_hop);
                crate::serial_write(b"\r\n");
            }
            return;
        }
        unsafe {
            network_stack_mut().build_dhcp_unicast_datagram(
                lease.dhcp_server,
                &payload,
                &mut *addr_of_mut!(TRANSMIT_BUFFER),
            )
        }
    };
    let Ok(frame_length) = frame_length else {
        report_dhcp_ignore(b"lease_request_frame_build_failed");
        return;
    };
    match send_frame_fragmented(unsafe { &(&*addr_of!(TRANSMIT_BUFFER))[..frame_length] }) {
        Ok(()) => {
            let state = unsafe { addr_of!(DHCP_LIFECYCLE).read() };
            if rebinding {
                crate::serial_write(b"NORTHSTAR_NET_DHCP_REBIND_REQUEST broadcast=1 attempt=");
            } else {
                crate::serial_write(b"NORTHSTAR_NET_DHCP_RENEW_REQUEST unicast=1 server=");
                write_ipv4(lease.dhcp_server);
                crate::serial_write(b" attempt=");
            }
            crate::serial_write_u32(state.retries_in_phase() as u32);
            crate::serial_write(b" xid=");
            crate::serial_write_u32(xid);
            crate::serial_write(b"\r\n");
        }
        Err(error) => report_udp_io_error(error),
    }
}

fn handle_dhcp_lifecycle_reply(frame_length: usize) {
    let state = unsafe { addr_of!(DHCP_LIFECYCLE).read().state() };
    if !matches!(
        state,
        dhcp_lifecycle::State::Renewing | dhcp_lifecycle::State::Rebinding
    ) {
        return;
    }
    let Some(current) = (unsafe { addr_of!(DHCP_LEASE).read() }) else {
        return;
    };
    let xid = unsafe { addr_of!(DHCP_RENEWAL_XID).read() };
    if xid == 0 {
        return;
    }
    let mac = unsafe { network_stack_mut().local_mac() };
    let (reply, source_ip) = match read_dhcp_reply(frame_length, xid, mac) {
        Ok(reply) => reply,
        Err(error) => {
            report_dhcp_ignore(error.name());
            return;
        }
    };
    if reply.server_identifier != Some(source_ip)
        || (state == dhcp_lifecycle::State::Renewing && source_ip != current.dhcp_server)
    {
        report_dhcp_ignore(b"lifecycle_server_identity_mismatch");
        return;
    }
    match reply.message_type {
        MessageType::Nak => {
            crate::serial_write(b"NORTHSTAR_NET_DHCP_NAK phase=");
            if state == dhcp_lifecycle::State::Renewing {
                crate::serial_write(b"renewing");
            } else {
                crate::serial_write(b"rebinding");
            }
            crate::serial_write(b" server=");
            write_ipv4(source_ip);
            crate::serial_write(b" action=revoke_lease\r\n");
            revoke_dhcp_lease(b"server_nak");
        }
        MessageType::Ack => match validate_renewal_ack(current, &reply) {
            Ok(lease) => {
                let Some(now_ticks) = monotonic_ticks() else {
                    report_dhcp_ignore(b"renewal_clock_unavailable");
                    return;
                };
                if !install_dhcp_lease(lease, now_ticks) {
                    report_dhcp_ignore(b"renewal_clock_rebind_failed");
                    return;
                }
                crate::serial_write(b"NORTHSTAR_NET_DHCP_ACK phase=renewal address=");
                write_ipv4(lease.address);
                crate::serial_write(b" server=");
                write_ipv4(lease.dhcp_server);
                crate::serial_write(b" lease_seconds=");
                crate::serial_write_u32(lease.lease_seconds);
                let lifecycle = unsafe { addr_of!(DHCP_LIFECYCLE).read() };
                crate::serial_write(b" t1_seconds=");
                crate::serial_write_u32(lifecycle.t1_seconds());
                crate::serial_write(b" t2_seconds=");
                crate::serial_write_u32(lifecycle.t2_seconds());
                crate::serial_write(b" action=refresh_config_snapshot\r\n");
            }
            Err(reason) => report_dhcp_ignore(reason),
        },
        MessageType::Offer => report_dhcp_ignore(b"unexpected_offer_during_lifecycle"),
    }
}

/// Return a kernel-owned value copy of the current DHCP configuration.
pub fn network_config_snapshot() -> NetworkConfigSnapshot {
    service_dhcp_lifecycle();
    if let Some(now_ticks) = monotonic_ticks() {
        refresh_network_config(now_ticks);
    }
    unsafe { addr_of!(NETWORK_CONFIG).read() }
}

/// Report the kernel-owned connected subnet and optional DHCP default route.
pub fn route_status() -> i64 {
    service_dhcp_lifecycle();
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        crate::serial_write(b"NORTHSTAR_NET_ROUTE_STATUS unavailable=no_device\r\n");
        crate::console_write(b"IPv4 network unavailable (no device)\r\n");
        return 0;
    }
    let stack = unsafe { network_stack_mut() };
    let local_ip = stack.local_ip();
    let netmask = stack.netmask();
    let gateway = stack.gateway();
    let dns_server = unsafe { addr_of!(DNS_SERVER).read() };

    crate::serial_write(b"NORTHSTAR_NET_ROUTE_STATUS local=");
    write_ipv4(local_ip);
    crate::serial_write(b" netmask=");
    write_ipv4(netmask);
    crate::serial_write(b" gateway=");
    write_ipv4(gateway.unwrap_or([0; 4]));
    crate::serial_write(b" dns=");
    write_ipv4(dns_server.unwrap_or([0; 4]));
    crate::serial_write(b"\r\n");

    crate::console_write(b"IPv4 address ");
    console_write_ipv4(local_ip);
    crate::console_write(b" mask ");
    console_write_ipv4(netmask);
    crate::console_write(b"; default via ");
    if let Some(gateway) = gateway {
        console_write_ipv4(gateway);
    } else {
        crate::console_write(b"none");
    }
    crate::console_write(b"; DNS ");
    if let Some(server) = dns_server {
        console_write_ipv4(server);
    } else {
        crate::console_write(b"none");
    }
    crate::console_write(b"\r\n");
    0
}

/// Service at most one RX descriptor; called while the shell waits for input.
pub fn service_once() {
    let _ = poll_once();
}

/// Send one bounded same-link ICMP echo request and wait for its validated reply.
pub fn ping(index: usize, address: u64) -> i64 {
    let target = match read_user_ipv4(index, address) {
        Ok(ip) => ip,
        Err(error) => return error,
    };
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        crate::serial_write(b"NORTHSTAR_NET_PING_NO_DEVICE\r\n");
        return ERROR_NO_DEVICE;
    }

    let next_hop = match unsafe { network_stack_mut().route_next_hop(target) } {
        Ok(next_hop) => next_hop,
        Err(_) => {
            crate::serial_write(b"NORTHSTAR_NET_PING_UNREACHABLE dst=");
            write_ipv4(target);
            crate::serial_write(b" reason=no_route\r\n");
            return ERROR_NETWORK_UNREACHABLE;
        }
    };
    let local_ip = unsafe { network_stack_mut() }.local_ip();

    let sequence = unsafe {
        let next = addr_of!(PING_SEQUENCE).read().wrapping_add(1);
        addr_of_mut!(PING_SEQUENCE).write(next);
        next
    };
    let identifier = PING_IDENTIFIER_PREFIX | local_ip[3] as u16;
    let mut echo_sent = false;
    let mut arp_requests = 0usize;

    crate::serial_write(b"NORTHSTAR_NET_PING_START src=");
    write_ipv4(local_ip);
    crate::serial_write(b" dst=");
    write_ipv4(target);
    crate::serial_write(b" seq=");
    crate::serial_write_u32(sequence as u32);
    crate::serial_write(b"\r\n");

    for poll in 0..PING_POLL_LIMIT {
        let resolved = unsafe { network_stack_mut().arp_lookup(next_hop).is_some() };
        if !resolved && poll % ARP_RETRY_POLLS == 0 && arp_requests < MAX_ARP_REQUESTS {
            let length = match unsafe {
                network_stack_mut().build_arp_request(next_hop, &mut *addr_of_mut!(TRANSMIT_BUFFER))
            } {
                Ok(length) => length,
                Err(_) => return ERROR_IO,
            };
            if let Err(error) =
                unsafe { send_frame_fragmented(&(&*addr_of!(TRANSMIT_BUFFER))[..length]) }
            {
                report_io_error(error);
                return ERROR_IO;
            }
            arp_requests += 1;
        }

        match poll_once() {
            Ok(Some((length, FrameKind::IcmpEchoReply))) => {
                if !echo_sent
                    || !matches_expected_reply(
                        length, target, next_hop, local_ip, identifier, sequence,
                    )
                {
                    continue;
                }
                crate::serial_write(b"NORTHSTAR_NET_PING_REPLY from=");
                write_ipv4(target);
                crate::serial_write(b" seq=");
                crate::serial_write_u32(sequence as u32);
                crate::serial_write(b" payload_bytes=");
                crate::serial_write_u32(PING_PAYLOAD.len() as u32);
                crate::serial_write(b" checksum=valid\r\n");
                return 0;
            }
            Ok(Some(_)) | Ok(None) => {}
            Err(error) => {
                report_io_error(error);
                return ERROR_IO;
            }
        }

        if !echo_sent && unsafe { network_stack_mut().arp_lookup(next_hop).is_some() } {
            let length = match unsafe {
                network_stack_mut().build_echo_request(
                    target,
                    identifier,
                    sequence,
                    PING_PAYLOAD,
                    &mut *addr_of_mut!(TRANSMIT_BUFFER),
                )
            } {
                Ok(length) => length,
                Err(_) => return ERROR_IO,
            };
            if let Err(error) =
                unsafe { send_frame_fragmented(&(&*addr_of!(TRANSMIT_BUFFER))[..length]) }
            {
                report_io_error(error);
                return ERROR_IO;
            }
            echo_sent = true;
        }
        core::hint::spin_loop();
    }

    crate::serial_write(b"NORTHSTAR_NET_PING_TIMEOUT dst=");
    write_ipv4(target);
    crate::serial_write(b" next_hop=");
    write_ipv4(next_hop);
    crate::serial_write(b" arp_requests=");
    crate::serial_write_u32(arp_requests as u32);
    crate::serial_write(b" polls=");
    crate::serial_write_u32(PING_POLL_LIMIT as u32);
    let (irq_entries, rx_irq_entries, descriptor_reads, idle_hlt_waits, pic_eois) =
        crate::e1000::interrupt_counters();
    crate::serial_write(b" irq_entries=");
    crate::serial_write_u32(irq_entries as u32);
    crate::serial_write(b" rx_irq_entries=");
    crate::serial_write_u32(rx_irq_entries as u32);
    crate::serial_write(b" descriptor_reads=");
    crate::serial_write_u32(descriptor_reads as u32);
    crate::serial_write(b" idle_hlt_waits=");
    crate::serial_write_u32(idle_hlt_waits as u32);
    crate::serial_write(b" pic_eois=");
    crate::serial_write_u32(pic_eois as u32);
    crate::serial_write(b"\r\n");
    ERROR_TIMEOUT
}

/// Send one bounded UDP datagram. Arguments are a shell-owned ASCII command tail:
/// `IPv4 SOURCE_PORT DESTINATION_PORT TEXT`; all network state stays in the kernel.
pub fn udp_send(index: usize, address: u64) -> i64 {
    let mut arguments = [0u8; MAX_UDP_COMMAND_BYTES];
    let length = match read_user_text(index, address, &mut arguments) {
        Ok(length) => length,
        Err(error) => return error,
    };
    let Some((target, source_port, destination_port, payload)) =
        parse_udp_send_arguments(&arguments[..length])
    else {
        return ERROR_INVALID_ARGUMENT;
    };
    if payload.len() > network::MAX_UDP_PAYLOAD_BYTES {
        return ERROR_MESSAGE_TOO_LARGE;
    }
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        crate::serial_write(b"NORTHSTAR_NET_UDP_SEND_NO_DEVICE\r\n");
        return ERROR_NO_DEVICE;
    }

    let local_ip = unsafe { network_stack_mut() }.local_ip();
    let is_broadcast =
        target == [255; 4] || target == unsafe { network_stack_mut().broadcast_ip() };
    let next_hop = if is_broadcast {
        target
    } else {
        match unsafe { network_stack_mut().route_next_hop(target) } {
            Ok(next_hop) => next_hop,
            Err(_) => {
                crate::serial_write(b"NORTHSTAR_NET_UDP_SEND_UNREACHABLE dst=");
                write_ipv4(target);
                crate::serial_write(b" reason=no_route\r\n");
                return ERROR_NETWORK_UNREACHABLE;
            }
        }
    };
    crate::serial_write(b"NORTHSTAR_NET_UDP_SEND_START src=");
    write_ipv4(local_ip);
    crate::serial_write(b" dst=");
    write_ipv4(target);
    if !is_broadcast {
        crate::serial_write(b" via=");
        write_ipv4(next_hop);
    }
    crate::serial_write(b" src_port=");
    crate::serial_write_u32(source_port as u32);
    crate::serial_write(b" dst_port=");
    crate::serial_write_u32(destination_port as u32);
    crate::serial_write(b" payload_bytes=");
    crate::serial_write_u32(payload.len() as u32);
    crate::serial_write(b"\r\n");

    let mut arp_requests = 0usize;
    for poll in 0..UDP_POLL_LIMIT {
        let resolved =
            is_broadcast || unsafe { network_stack_mut().arp_lookup(next_hop).is_some() };
        if !resolved && poll % ARP_RETRY_POLLS == 0 && arp_requests < MAX_ARP_REQUESTS {
            let length = match unsafe {
                network_stack_mut().build_arp_request(next_hop, &mut *addr_of_mut!(TRANSMIT_BUFFER))
            } {
                Ok(length) => length,
                Err(_) => return ERROR_IO,
            };
            if let Err(error) =
                unsafe { send_frame_fragmented(&(&*addr_of!(TRANSMIT_BUFFER))[..length]) }
            {
                report_udp_io_error(error);
                return ERROR_IO;
            }
            arp_requests += 1;
        }
        if let Err(error) = poll_once() {
            report_udp_io_error(error);
            return ERROR_IO;
        }
        if is_broadcast || unsafe { network_stack_mut().arp_lookup(next_hop).is_some() } {
            let length = match unsafe {
                network_stack_mut().build_udp_datagram(
                    target,
                    source_port,
                    destination_port,
                    payload,
                    &mut *addr_of_mut!(TRANSMIT_BUFFER),
                )
            } {
                Ok(length) => length,
                Err(network::ProtocolError::PayloadTooLarge)
                | Err(network::ProtocolError::OutputBufferTooSmall) => {
                    return ERROR_MESSAGE_TOO_LARGE
                }
                Err(_) => return ERROR_IO,
            };
            if let Err(error) =
                unsafe { send_frame_fragmented(&(&*addr_of!(TRANSMIT_BUFFER))[..length]) }
            {
                report_udp_io_error(error);
                return ERROR_IO;
            }
            crate::serial_write(b"NORTHSTAR_NET_UDP_SENT bytes=");
            crate::serial_write_u32(payload.len() as u32);
            crate::serial_write(b" checksum=valid\r\n");
            return 0;
        }
        core::hint::spin_loop();
    }

    crate::serial_write(b"NORTHSTAR_NET_UDP_SEND_TIMEOUT dst=");
    write_ipv4(target);
    if !is_broadcast {
        crate::serial_write(b" next_hop=");
        write_ipv4(next_hop);
    }
    crate::serial_write(b" arp_requests=");
    crate::serial_write_u32(arp_requests as u32);
    crate::serial_write(b" polls=");
    crate::serial_write_u32(UDP_POLL_LIMIT as u32);
    crate::serial_write(b"\r\n");
    ERROR_TIMEOUT
}

/// Wait for one datagram addressed to `port`, copying it to a validated CPL3 buffer.
/// A datagram larger than that buffer is consumed and reported as EMSGSIZE; no prefix
/// is copied, so callers never mistake truncated application data for a full message.
pub fn udp_receive(index: usize, port_address: u64, output_address: u64, capacity: u64) -> i64 {
    let mut port_text = [0u8; 6];
    let port_length = match read_user_text(index, port_address, &mut port_text) {
        Ok(length) => length,
        Err(error) => return error,
    };
    let Some(port) = parse_udp_port(&port_text[..port_length]) else {
        return ERROR_INVALID_ARGUMENT;
    };
    let Ok(capacity) = usize::try_from(capacity) else {
        return ERROR_TOO_LARGE;
    };
    if capacity == 0 || capacity > MAX_UDP_RECEIVE_BYTES {
        return ERROR_TOO_LARGE;
    }
    if !super::user_range_is_accessible(index, output_address, capacity, true) {
        return ERROR_BAD_ADDRESS;
    }
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        crate::serial_write(b"NORTHSTAR_NET_UDP_RECV_NO_DEVICE\r\n");
        return ERROR_NO_DEVICE;
    }

    crate::serial_write(b"NORTHSTAR_NET_UDP_RECV_START port=");
    crate::serial_write_u32(port as u32);
    crate::serial_write(b" polls=");
    crate::serial_write_u32(UDP_POLL_LIMIT as u32);
    crate::serial_write(b"\r\n");
    for _ in 0..UDP_POLL_LIMIT {
        if let Some(result) = take_pending_udp(index, port, output_address, capacity) {
            return result;
        }
        match poll_once() {
            Ok(Some(_)) | Ok(None) => {}
            Err(error) => {
                report_udp_io_error(error);
                return ERROR_IO;
            }
        }
        core::hint::spin_loop();
    }
    crate::serial_write(b"NORTHSTAR_NET_UDP_RECV_TIMEOUT port=");
    crate::serial_write_u32(port as u32);
    crate::serial_write(b" polls=");
    crate::serial_write_u32(UDP_POLL_LIMIT as u32);
    crate::serial_write(b"\r\n");
    ERROR_TIMEOUT
}

/// Open one bounded kernel-owned TCP/IPv4 client connection, send a segmented byte
/// stream, verify the peer's echo, and close with FIN. No socket handle or user
/// pointer survives this OS_ROOT-only syscall.
pub fn tcp_echo(index: usize, address: u64) -> i64 {
    let mut arguments = [0u8; MAX_TCP_COMMAND_BYTES];
    let length = match read_user_text(index, address, &mut arguments) {
        Ok(length) => length,
        Err(error) => return error,
    };
    let Some((target, destination_port, payload)) = parse_tcp_echo_arguments(&arguments[..length])
    else {
        return ERROR_INVALID_ARGUMENT;
    };
    if payload.len() > tcp::MAX_SHELL_STREAM_BYTES {
        return ERROR_MESSAGE_TOO_LARGE;
    }
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        crate::serial_write(b"NORTHSTAR_NET_TCP_NO_DEVICE\r\n");
        return ERROR_NO_DEVICE;
    }

    let next_hop = match unsafe { network_stack_mut().route_next_hop(target) } {
        Ok(next_hop) => next_hop,
        Err(_) => {
            crate::serial_write(b"NORTHSTAR_NET_TCP_UNREACHABLE dst=");
            write_ipv4(target);
            crate::serial_write(b" reason=no_route\r\n");
            return ERROR_NETWORK_UNREACHABLE;
        }
    };
    if let Err(error) = tcp_resolve_neighbor(next_hop) {
        return error;
    }

    let local_ip = unsafe { network_stack_mut().local_ip() };
    let local_port = unsafe {
        let sequence = addr_of!(TCP_SEQUENCE).read().wrapping_add(1);
        addr_of_mut!(TCP_SEQUENCE).write(sequence);
        TCP_LOCAL_PORT_BASE + (sequence & 0x3fff)
    };
    let initial_sequence = 0x4e53_0000u32
        ^ u32::from_be_bytes(local_ip)
        ^ ((local_port as u32) << 8)
        ^ destination_port as u32;
    unsafe {
        let connection = &mut *addr_of_mut!(TCP_CONNECTION);
        *connection = TcpControlBlock::new();
        connection.state = TcpState::SynSent;
        connection.initial_sequence = initial_sequence;
        connection.local_ip = local_ip;
        connection.remote_ip = target;
        connection.next_hop = next_hop;
        connection.local_port = local_port;
        connection.remote_port = destination_port;
        connection.send_unacknowledged = initial_sequence;
        connection.send_next = initial_sequence;
        connection.application_length = payload.len();
        connection.application_payload[..payload.len()].copy_from_slice(payload);
    }

    crate::serial_write(b"NORTHSTAR_NET_TCP_CONNECT_START local=");
    write_ipv4(local_ip);
    crate::serial_write(b" remote=");
    write_ipv4(target);
    crate::serial_write(b" local_port=");
    crate::serial_write_u32(local_port as u32);
    crate::serial_write(b" remote_port=");
    crate::serial_write_u32(destination_port as u32);
    crate::serial_write(b" payload_bytes=");
    crate::serial_write_u32(payload.len() as u32);
    crate::serial_write(b" mss=");
    crate::serial_write_u32(tcp::MSS_BYTES as u32);
    crate::serial_write(b" max_stream=");
    crate::serial_write_u32(tcp::MAX_SHELL_STREAM_BYTES as u32);
    crate::serial_write(b" retry_poll_limit=");
    crate::serial_write_u32(tcp::RETRY_POLL_LIMIT);
    crate::serial_write(b"\r\n");

    if let Err(failure) = tcp_queue_pending(tcp::SYN, &[]) {
        return tcp_fail(failure, b"syn_queue");
    }
    if let Err(failure) = tcp_send_pending() {
        return tcp_fail(failure, b"syn_send");
    }
    if let Err(failure) = tcp_wait_for_state(TcpState::Established) {
        return tcp_fail(failure, b"handshake");
    }
    crate::serial_write(b"NORTHSTAR_NET_TCP_CONNECTED state=established checksum=valid\r\n");

    let sent_segments = match tcp_send_stream_with_fin(payload) {
        Ok(segments) => segments,
        Err(failure) => return tcp_fail(failure, b"stream_send"),
    };
    crate::serial_write(b"NORTHSTAR_NET_TCP_TX bytes=");
    crate::serial_write_u32(payload.len() as u32);
    crate::serial_write(b" segments=");
    crate::serial_write_u32(sent_segments as u32);
    crate::serial_write(b" mss=");
    crate::serial_write_u32(tcp::MSS_BYTES as u32);
    crate::serial_write(b" acknowledged=all\r\n");

    let expected_echo_length = unsafe { (*addr_of!(TCP_CONNECTION)).application_length };
    if let Err(failure) = tcp_wait_for_receive_bytes(expected_echo_length) {
        return tcp_fail(failure, b"echo_receive");
    }

    let (received_length, matches_echo) = unsafe {
        let connection = &*addr_of!(TCP_CONNECTION);
        (
            connection.received_length,
            connection.received_length == connection.application_length
                && connection.received_payload[..connection.received_length]
                    == connection.application_payload[..connection.application_length],
        )
    };
    if !matches_echo {
        return tcp_fail(TcpFailure::Protocol, b"echo_mismatch");
    }

    crate::serial_write(b"NORTHSTAR_NET_TCP_RX bytes=");
    crate::serial_write_u32(received_length as u32);
    crate::serial_write(b" checksum=valid sequence=contiguous\r\n");
    crate::console_write(b"TCP echo response: ");
    crate::console_write(unsafe {
        &(&(*addr_of!(TCP_CONNECTION)).received_payload)[..received_length]
    });
    crate::console_write(b"\r\n");

    let consume_result = unsafe {
        let connection = &mut *addr_of_mut!(TCP_CONNECTION);
        connection.receive_reassembly.consume_prefix(
            received_length,
            &mut connection.received_payload,
            tcp::MAX_SHELL_STREAM_BYTES,
            &mut connection.receive_next,
            &mut connection.received_length,
            connection.peer_fin,
        )
    };
    if consume_result.is_err() {
        return tcp_fail(TcpFailure::Protocol, b"echo_consume");
    }
    let (window, acknowledgement) = unsafe {
        let connection = &*addr_of!(TCP_CONNECTION);
        (tcp_receive_window(connection), connection.receive_next)
    };
    if let Err(failure) = tcp_send_ack() {
        return tcp_fail(failure, b"echo_window_update");
    }
    crate::serial_write(b"NORTHSTAR_NET_TCP_CLIENT_WINDOW_UPDATE consumed=");
    crate::serial_write_u32(received_length as u32);
    crate::serial_write(b" advertised=");
    crate::serial_write_u32(window as u32);
    crate::serial_write(b" ack=");
    crate::serial_write_u32(acknowledgement);
    crate::serial_write(b"\r\n");

    if let Err(failure) = tcp_wait_for_peer_fin() {
        return tcp_fail(failure, b"peer_fin");
    }
    crate::serial_write(b"NORTHSTAR_NET_TCP_SUCCESS bytes=");
    crate::serial_write_u32(received_length as u32);
    crate::serial_write(b" close=fin_ack_fin_ack\r\n");
    tcp_time_wait_store_connection(unsafe { &*addr_of!(TCP_CONNECTION) });
    unsafe { addr_of_mut!(TCP_CONNECTION).write(TcpControlBlock::new()) };
    0
}

/// Accept one bounded kernel-owned TCP/IPv4 echo connection on behalf of OS_ROOT.
pub fn tcp_serve(index: usize, address: u64) -> i64 {
    tcp_server::serve(index, address)
}

fn user_udp_socket(index: usize) -> &'static UserUdpSocket {
    unsafe {
        &(*addr_of!(USER_UDP_SOCKETS)
            .cast::<UserUdpSocket>()
            .add(index))
    }
}

fn user_udp_socket_mut(index: usize) -> &'static mut UserUdpSocket {
    unsafe {
        &mut (*addr_of_mut!(USER_UDP_SOCKETS)
            .cast::<UserUdpSocket>()
            .add(index))
    }
}

fn user_udp_socket_index(owner_task: u32, handle: u64) -> Result<usize, i64> {
    let slots = unsafe { &*addr_of!(USER_UDP_SOCKETS) };
    let Some(index) = slots
        .iter()
        .position(|slot| slot.in_use && slot.handle == handle)
    else {
        return Err(ERROR_BAD_DESCRIPTOR);
    };
    if slots[index].owner_task != owner_task {
        return Err(ERROR_BAD_DESCRIPTOR);
    }
    Ok(index)
}

fn user_udp_next_generation(previous: u64) -> u64 {
    let next = (previous & USER_UDP_HANDLE_GENERATION_MASK) + 1;
    if next > USER_UDP_HANDLE_GENERATION_MASK {
        1
    } else {
        next
    }
}

/// Reserve one of two kernel-owned UDP datagram slots for this task.
pub fn udp_socket_open(owner_task: u32) -> i64 {
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        return ERROR_NO_DEVICE;
    }
    let Some(index) = (0..USER_UDP_SOCKET_COUNT).find(|index| !user_udp_socket(*index).in_use)
    else {
        return ERROR_TOO_MANY_OPEN_FILES;
    };
    let generation = user_udp_next_generation(user_udp_socket(index).generation);
    let handle = USER_UDP_HANDLE_MAGIC | (generation << 8) | (index as u64 + 1);
    *user_udp_socket_mut(index) = UserUdpSocket {
        owner_task,
        handle,
        generation,
        in_use: true,
        ..UserUdpSocket::new()
    };
    crate::serial_write(b"NORTHSTAR_NET_UDP_USER_OPEN task=");
    crate::serial_write_u32(owner_task);
    crate::serial_write(b" slot=");
    crate::serial_write_u32(index as u32);
    crate::serial_write(b" handle=");
    crate::serial_write_hex(handle);
    crate::serial_write(b"\r\n");
    handle as i64
}

/// Bind a task-owned UDP handle to the local address and one nonzero port.
pub fn udp_socket_bind(owner_task: u32, handle: u64, requested_ip: [u8; 4], port: u16) -> i64 {
    let index = match user_udp_socket_index(owner_task, handle) {
        Ok(index) => index,
        Err(error) => return error,
    };
    if port == 0 {
        return ERROR_INVALID_ARGUMENT;
    }
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        return ERROR_NO_DEVICE;
    }
    if user_udp_socket(index).bound {
        return ERROR_INVALID_ARGUMENT;
    }
    let local_ip = unsafe { network_stack_mut().local_ip() };
    if requested_ip != [0; 4] && requested_ip != local_ip {
        return ERROR_ADDRESS_NOT_AVAILABLE;
    }
    if (0..USER_UDP_SOCKET_COUNT).any(|other| {
        other != index
            && user_udp_socket(other).in_use
            && user_udp_socket(other).bound
            && user_udp_socket(other).local_port == port
    }) {
        return ERROR_ADDRESS_IN_USE;
    }
    let socket = user_udp_socket_mut(index);
    socket.bound = true;
    socket.local_ip = local_ip;
    socket.local_port = port;
    crate::serial_write(b"NORTHSTAR_NET_UDP_USER_BIND task=");
    crate::serial_write_u32(owner_task);
    crate::serial_write(b" local=");
    write_ipv4(local_ip);
    crate::serial_write(b" port=");
    crate::serial_write_u32(port as u32);
    crate::serial_write(b"\r\n");
    0
}

/// Send one datagram through a bound task-owned socket. Payload bytes are already
/// copied into a fixed kernel buffer by the syscall dispatcher.
pub fn udp_socket_sendto(
    owner_task: u32,
    handle: u64,
    target: [u8; 4],
    destination_port: u16,
    payload: &[u8],
) -> i64 {
    if payload.len() > USER_UDP_MAX_DATAGRAM_BYTES {
        return ERROR_MESSAGE_TOO_LARGE;
    }
    if target == [0; 4] || (224..=239).contains(&target[0]) || destination_port == 0 {
        return ERROR_INVALID_ARGUMENT;
    }
    let index = match user_udp_socket_index(owner_task, handle) {
        Ok(index) => index,
        Err(error) => return error,
    };
    if !user_udp_socket(index).bound {
        return ERROR_INVALID_ARGUMENT;
    }
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        return ERROR_NO_DEVICE;
    }
    let local_ip = user_udp_socket(index).local_ip;
    let local_port = user_udp_socket(index).local_port;
    let is_broadcast =
        target == [255; 4] || target == unsafe { network_stack_mut().broadcast_ip() };
    let next_hop = if is_broadcast {
        target
    } else {
        match unsafe { network_stack_mut().route_next_hop(target) } {
            Ok(next_hop) => next_hop,
            Err(_) => return ERROR_NETWORK_UNREACHABLE,
        }
    };
    crate::serial_write(b"NORTHSTAR_NET_UDP_USER_SEND_START task=");
    crate::serial_write_u32(owner_task);
    crate::serial_write(b" src=");
    write_ipv4(local_ip);
    crate::serial_write(b" dst=");
    write_ipv4(target);
    crate::serial_write(b" src_port=");
    crate::serial_write_u32(local_port as u32);
    crate::serial_write(b" dst_port=");
    crate::serial_write_u32(destination_port as u32);
    crate::serial_write(b" bytes=");
    crate::serial_write_u32(payload.len() as u32);
    crate::serial_write(b"\r\n");

    let mut arp_requests = 0usize;
    for poll in 0..USER_UDP_SEND_POLL_LIMIT {
        let resolved =
            is_broadcast || unsafe { network_stack_mut().arp_lookup(next_hop).is_some() };
        if !resolved && poll % ARP_RETRY_POLLS == 0 && arp_requests < MAX_ARP_REQUESTS {
            let length = match unsafe {
                network_stack_mut().build_arp_request(next_hop, &mut *addr_of_mut!(TRANSMIT_BUFFER))
            } {
                Ok(length) => length,
                Err(_) => return ERROR_IO,
            };
            if let Err(error) =
                unsafe { send_frame_fragmented(&(&*addr_of!(TRANSMIT_BUFFER))[..length]) }
            {
                report_udp_io_error(error);
                return ERROR_IO;
            }
            arp_requests += 1;
        }
        if let Err(error) = poll_once() {
            report_udp_io_error(error);
            return ERROR_IO;
        }
        if is_broadcast || unsafe { network_stack_mut().arp_lookup(next_hop).is_some() } {
            let length = match unsafe {
                network_stack_mut().build_udp_datagram(
                    target,
                    local_port,
                    destination_port,
                    payload,
                    &mut *addr_of_mut!(TRANSMIT_BUFFER),
                )
            } {
                Ok(length) => length,
                Err(network::ProtocolError::PayloadTooLarge)
                | Err(network::ProtocolError::OutputBufferTooSmall) => {
                    return ERROR_MESSAGE_TOO_LARGE;
                }
                Err(_) => return ERROR_IO,
            };
            if let Err(error) =
                unsafe { send_frame_fragmented(&(&*addr_of!(TRANSMIT_BUFFER))[..length]) }
            {
                report_udp_io_error(error);
                return ERROR_IO;
            }
            crate::serial_write(b"NORTHSTAR_NET_UDP_USER_SENT bytes=");
            crate::serial_write_u32(payload.len() as u32);
            crate::serial_write(b" checksum=valid\r\n");
            return payload.len() as i64;
        }
        core::hint::spin_loop();
    }
    crate::serial_write(b"NORTHSTAR_NET_UDP_USER_SEND_TIMEOUT dst=");
    write_ipv4(target);
    crate::serial_write(b" polls=");
    crate::serial_write_u32(USER_UDP_SEND_POLL_LIMIT as u32);
    crate::serial_write(b"\r\n");
    ERROR_TIMEOUT
}

/// Receive one datagram from a bounded per-socket kernel queue. Oversized messages
/// are consumed and reported as EMSGSIZE without copying a partial payload.
pub fn udp_socket_receivefrom(
    owner_task: u32,
    handle: u64,
    output: &mut [u8],
) -> Result<([u8; 4], u16, usize), i64> {
    if output.is_empty() {
        return Err(ERROR_INVALID_ARGUMENT);
    }
    if output.len() > USER_UDP_MAX_DATAGRAM_BYTES {
        return Err(ERROR_MESSAGE_TOO_LARGE);
    }
    let index = user_udp_socket_index(owner_task, handle)?;
    if !user_udp_socket(index).bound {
        return Err(ERROR_INVALID_ARGUMENT);
    }
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        return Err(ERROR_NO_DEVICE);
    }
    for _ in 0..USER_UDP_POLL_LIMIT {
        if user_udp_socket(index).datagram_ready {
            let socket = user_udp_socket(index);
            let original_length = socket.datagram_length;
            if original_length > output.len()
                || original_length > USER_UDP_MAX_DATAGRAM_BYTES
                || socket.datagram_stored_length != original_length
            {
                let socket = user_udp_socket_mut(index);
                socket.datagram_ready = false;
                socket.datagram_length = 0;
                socket.datagram_stored_length = 0;
                crate::serial_write(b"NORTHSTAR_NET_UDP_USER_TRUNCATED task=");
                crate::serial_write_u32(owner_task);
                crate::serial_write(b" port=");
                crate::serial_write_u32(socket.local_port as u32);
                crate::serial_write(b" bytes=");
                crate::serial_write_u32(original_length as u32);
                crate::serial_write(b" capacity=");
                crate::serial_write_u32(output.len() as u32);
                crate::serial_write(b"\r\n");
                return Err(ERROR_MESSAGE_TOO_LARGE);
            }
            let source_ip = socket.source_ip;
            let source_port = socket.source_port;
            let length = socket.datagram_stored_length;
            output[..length].copy_from_slice(&socket.datagram_payload[..length]);
            let socket = user_udp_socket_mut(index);
            socket.datagram_ready = false;
            socket.datagram_length = 0;
            socket.datagram_stored_length = 0;
            crate::serial_write(b"NORTHSTAR_NET_UDP_USER_RX task=");
            crate::serial_write_u32(owner_task);
            crate::serial_write(b" src=");
            write_ipv4(source_ip);
            crate::serial_write(b" src_port=");
            crate::serial_write_u32(source_port as u32);
            crate::serial_write(b" dst_port=");
            crate::serial_write_u32(socket.local_port as u32);
            crate::serial_write(b" bytes=");
            crate::serial_write_u32(length as u32);
            crate::serial_write(b" checksum=valid\r\n");
            return Ok((source_ip, source_port, length));
        }
        if let Err(error) = poll_once() {
            report_udp_io_error(error);
            return Err(ERROR_IO);
        }
        core::hint::spin_loop();
    }
    crate::serial_write(b"NORTHSTAR_NET_UDP_USER_RECV_TIMEOUT task=");
    crate::serial_write_u32(owner_task);
    crate::serial_write(b" port=");
    crate::serial_write_u32(user_udp_socket(index).local_port as u32);
    crate::serial_write(b" polls=");
    crate::serial_write_u32(USER_UDP_POLL_LIMIT as u32);
    crate::serial_write(b"\r\n");
    Err(ERROR_TIMEOUT)
}

/// Close one task-owned datagram handle and release its fixed slot.
pub fn udp_socket_close(owner_task: u32, handle: u64) -> i64 {
    let index = match user_udp_socket_index(owner_task, handle) {
        Ok(index) => index,
        Err(error) => return error,
    };
    let generation = user_udp_socket(index).generation;
    *user_udp_socket_mut(index) = UserUdpSocket {
        generation,
        ..UserUdpSocket::new()
    };
    crate::serial_write(b"NORTHSTAR_NET_UDP_USER_CLOSE task=");
    crate::serial_write_u32(owner_task);
    crate::serial_write(b" slot=");
    crate::serial_write_u32(index as u32);
    crate::serial_write(b"\r\n");
    0
}

/// Release all UDP handles and queued datagrams owned by an exiting/faulted task.
pub fn udp_socket_cleanup(owner_task: u32) {
    let mut released = 0usize;
    for index in 0..USER_UDP_SOCKET_COUNT {
        if user_udp_socket(index).in_use && user_udp_socket(index).owner_task == owner_task {
            let generation = user_udp_socket(index).generation;
            *user_udp_socket_mut(index) = UserUdpSocket {
                generation,
                ..UserUdpSocket::new()
            };
            released += 1;
        }
    }
    if released != 0 {
        crate::serial_write(b"NORTHSTAR_NET_UDP_USER_CLEANUP task=");
        crate::serial_write_u32(owner_task);
        crate::serial_write(b" sockets=");
        crate::serial_write_u32(released as u32);
        crate::serial_write(b" slots_free=");
        crate::serial_write_byte(if udp_user_api_slots_free() {
            b'1'
        } else {
            b'0'
        });
        crate::serial_write(b"\r\n");
    }
}

pub fn udp_user_api_slots_free() -> bool {
    (0..USER_UDP_SOCKET_COUNT).all(|index| !user_udp_socket(index).in_use)
}

#[cfg(northstar_udp_user_api_test)]
pub fn udp_user_api_handle_guard_test(owner_task: u32) -> bool {
    let previous = unsafe { addr_of!(USER_UDP_SOCKETS).read() };
    let handle = USER_UDP_HANDLE_MAGIC | (1 << 8) | 1;
    *user_udp_socket_mut(0) = UserUdpSocket {
        owner_task,
        handle,
        generation: 1,
        in_use: true,
        ..UserUdpSocket::new()
    };
    let wrong_owner_rejected =
        user_udp_socket_index(owner_task.wrapping_add(1), handle) == Err(ERROR_BAD_DESCRIPTOR);
    let forged_handle_rejected =
        user_udp_socket_index(owner_task, handle ^ (1 << 16)) == Err(ERROR_BAD_DESCRIPTOR);
    let generation_advances = user_udp_next_generation(1) == 2
        && user_udp_next_generation(USER_UDP_HANDLE_GENERATION_MASK) == 1;
    unsafe { addr_of_mut!(USER_UDP_SOCKETS).write(previous) };
    wrong_owner_rejected && forged_handle_rejected && generation_advances
}

fn user_tcp_socket(index: usize) -> &'static UserTcpSocket {
    unsafe {
        &(*addr_of!(USER_TCP_SOCKETS)
            .cast::<UserTcpSocket>()
            .add(index))
    }
}

fn user_tcp_socket_mut(index: usize) -> &'static mut UserTcpSocket {
    unsafe {
        &mut (*addr_of_mut!(USER_TCP_SOCKETS)
            .cast::<UserTcpSocket>()
            .add(index))
    }
}

fn user_tcp_socket_index(owner_task: u32, handle: u64) -> Result<usize, i64> {
    let slots = unsafe { &*addr_of!(USER_TCP_SOCKETS) };
    let Some(index) = slots
        .iter()
        .position(|slot| slot.in_use && slot.handle == handle)
    else {
        return Err(ERROR_BAD_DESCRIPTOR);
    };
    if slots[index].owner_task != owner_task {
        return Err(ERROR_BAD_DESCRIPTOR);
    }
    Ok(index)
}

fn user_tcp_listener_index(owner_task: u32, handle: u64) -> Result<(), i64> {
    let listener = unsafe { addr_of!(USER_TCP_LISTENER).read() };
    if !listener.in_use || listener.handle != handle || listener.owner_task != owner_task {
        return Err(ERROR_BAD_DESCRIPTOR);
    }
    Ok(())
}

fn user_tcp_next_generation(previous: u64) -> u64 {
    let next = (previous & USER_TCP_HANDLE_GENERATION_MASK) + 1;
    if next > USER_TCP_HANDLE_GENERATION_MASK {
        1
    } else {
        next
    }
}

pub(super) fn tcp_user_available_slots() -> usize {
    unsafe { &*addr_of!(USER_TCP_SOCKETS) }
        .iter()
        .filter(|socket| !socket.in_use)
        .count()
}

/// Reserve the single bounded user listener and return a task-owned opaque handle.
pub fn tcp_socket_bind(owner_task: u32, requested_ip: [u8; 4], port: u16) -> i64 {
    if port == 0 {
        return ERROR_INVALID_ARGUMENT;
    }
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        return ERROR_NO_DEVICE;
    }
    let local_ip = unsafe { network_stack_mut().local_ip() };
    if requested_ip != [0; 4] && requested_ip != local_ip {
        return ERROR_ADDRESS_NOT_AVAILABLE;
    }
    let current = unsafe { addr_of!(USER_TCP_LISTENER).read() };
    if current.in_use {
        return if current.port == port {
            ERROR_ADDRESS_IN_USE
        } else {
            ERROR_TOO_MANY_OPEN_FILES
        };
    }
    if tcp_server::is_active()
        || unsafe {
            (*addr_of!(TCP_CONNECTION)).state != TcpState::Closed
                && (*addr_of!(TCP_CONNECTION)).local_port == port
        }
        || unsafe {
            (&*addr_of!(USER_TCP_SOCKETS))
                .iter()
                .any(|socket| socket.in_use && socket.connection.local_port == port)
        }
    {
        return ERROR_ADDRESS_IN_USE;
    }
    let generation = user_tcp_next_generation(current.generation);
    let handle = USER_TCP_HANDLE_MAGIC | (generation << 8) | USER_TCP_LISTENER_HANDLE_TAG;
    unsafe {
        addr_of_mut!(USER_TCP_LISTENER).write(UserTcpListener {
            owner_task,
            handle,
            generation,
            port,
            in_use: true,
            listening: false,
        });
    }
    crate::serial_write(b"NORTHSTAR_NET_TCP_USER_BIND task=");
    crate::serial_write_u32(owner_task);
    crate::serial_write(b" local=");
    write_ipv4(local_ip);
    crate::serial_write(b" port=");
    crate::serial_write_u32(port as u32);
    crate::serial_write(b" handle=");
    crate::serial_write_hex(handle);
    crate::serial_write(b"\r\n");
    handle as i64
}

/// Begin listening with a one- or two-entry bounded pending handshake queue.
pub fn tcp_socket_listen(owner_task: u32, handle: u64, backlog: u64) -> i64 {
    if let Err(error) = user_tcp_listener_index(owner_task, handle) {
        return error;
    }
    if !(1..=USER_TCP_SOCKET_COUNT as u64).contains(&backlog) {
        return ERROR_INVALID_ARGUMENT;
    }
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        return ERROR_NO_DEVICE;
    }
    let listener = unsafe { addr_of!(USER_TCP_LISTENER).read() };
    if listener.listening {
        return ERROR_INVALID_ARGUMENT;
    }
    let local_ip = unsafe { network_stack_mut().local_ip() };
    if let Err(error) = tcp_server::listen_user(local_ip, listener.port, backlog as usize) {
        return error;
    }
    unsafe {
        addr_of_mut!(USER_TCP_LISTENER).write(UserTcpListener {
            listening: true,
            ..listener
        })
    };
    0
}

fn user_tcp_install_accepted(owner_task: u32, connection: TcpControlBlock) -> Result<u64, i64> {
    let Some(index) = (0..USER_TCP_SOCKET_COUNT).find(|index| !user_tcp_socket(*index).in_use)
    else {
        return Err(ERROR_TOO_MANY_OPEN_FILES);
    };
    let generation = user_tcp_next_generation(user_tcp_socket(index).generation);
    let handle = USER_TCP_HANDLE_MAGIC | (generation << 8) | (index as u64 + 1);
    let socket = user_tcp_socket_mut(index);
    socket.owner_task = owner_task;
    socket.handle = handle;
    socket.generation = generation;
    socket.in_use = true;
    socket.send_closed = false;
    socket.connection = connection;
    socket.received_total = connection
        .receive_reassembly
        .buffered_bytes(tcp::MAX_SHELL_STREAM_BYTES);
    socket.received_payload.fill(0);
    socket.received_payload[..tcp::MAX_SHELL_STREAM_BYTES]
        .copy_from_slice(&connection.received_payload);
    Ok(handle)
}

/// Block within a fixed polling bound until a handshaken peer can own one socket slot.
pub fn tcp_socket_accept(owner_task: u32, listener_handle: u64) -> i64 {
    if let Err(error) = user_tcp_listener_index(owner_task, listener_handle) {
        return error;
    }
    if !unsafe { addr_of!(USER_TCP_LISTENER).read() }.listening {
        return ERROR_INVALID_ARGUMENT;
    }
    if tcp_user_available_slots() == 0 {
        return ERROR_TOO_MANY_OPEN_FILES;
    }
    for _ in 0..TCP_CLOSE_POLL_LIMIT {
        if let Some(connection) = tcp_server::take_established() {
            match user_tcp_install_accepted(owner_task, connection) {
                Ok(handle) => {
                    let index = match user_tcp_socket_index(owner_task, handle) {
                        Ok(index) => index,
                        Err(error) => return error,
                    };
                    let saved = unsafe { user_tcp_activate(index) };
                    let window_update = tcp_send_ack();
                    unsafe { user_tcp_deactivate(index, saved) };
                    if let Err(failure) = window_update {
                        tcp_socket_cleanup_slot(index, true);
                        return tcp_failure_to_errno(failure);
                    }
                    crate::serial_write(b"NORTHSTAR_NET_TCP_USER_ACCEPT task=");
                    crate::serial_write_u32(owner_task);
                    crate::serial_write(b" local_port=");
                    crate::serial_write_u32(connection.local_port as u32);
                    crate::serial_write(b" peer=");
                    write_ipv4(connection.remote_ip);
                    crate::serial_write(b" peer_port=");
                    crate::serial_write_u32(connection.remote_port as u32);
                    crate::serial_write(b" handle=");
                    crate::serial_write_hex(handle);
                    crate::serial_write(b"\r\n");
                    return handle as i64;
                }
                Err(error) => return error,
            }
        }
        if let Err(error) = poll_once() {
            report_tcp_io_error(error);
            return ERROR_IO;
        }
        if let Err(failure) = tcp_server::service_user_pending() {
            return tcp_failure_to_errno(failure);
        }
        core::hint::spin_loop();
    }
    ERROR_TIMEOUT
}

unsafe fn user_tcp_activate(index: usize) -> TcpActivation {
    let saved = TcpActivation {
        connection: unsafe { addr_of!(TCP_CONNECTION).read() },
        active_user_slot: unsafe { addr_of!(TCP_ACTIVE_USER_SLOT).read() },
    };
    unsafe { addr_of_mut!(TCP_CONNECTION).write(user_tcp_socket(index).connection) };
    unsafe { addr_of_mut!(TCP_ACTIVE_USER_SLOT).write(Some(index)) };
    saved
}

unsafe fn user_tcp_deactivate(index: usize, saved: TcpActivation) {
    user_tcp_socket_mut(index).connection = unsafe { addr_of!(TCP_CONNECTION).read() };
    unsafe { addr_of_mut!(TCP_CONNECTION).write(saved.connection) };
    unsafe { addr_of_mut!(TCP_ACTIVE_USER_SLOT).write(saved.active_user_slot) };
}

/// Create one bounded OS_ROOT TCP client socket. The returned opaque handle is bound
/// to the creating task and one of two fixed kernel-owned slots.
pub fn tcp_socket_connect(owner_task: u32, target: [u8; 4], destination_port: u16) -> i64 {
    if target == [0; 4] || target[0] >= 224 || destination_port == 0 {
        return ERROR_INVALID_ARGUMENT;
    }
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        return ERROR_NO_DEVICE;
    }
    let Some(slot_index) = (0..USER_TCP_SOCKET_COUNT).find(|index| !user_tcp_socket(*index).in_use)
    else {
        return ERROR_TOO_MANY_OPEN_FILES;
    };
    let next_hop = match unsafe { network_stack_mut().route_next_hop(target) } {
        Ok(next_hop) => next_hop,
        Err(_) => return ERROR_NETWORK_UNREACHABLE,
    };
    if let Err(error) = tcp_resolve_neighbor(next_hop) {
        return error;
    }
    let local_ip = unsafe { network_stack_mut().local_ip() };
    let local_port = unsafe {
        let sequence = addr_of!(TCP_SEQUENCE).read().wrapping_add(1);
        addr_of_mut!(TCP_SEQUENCE).write(sequence);
        TCP_LOCAL_PORT_BASE + (sequence & 0x3fff)
    };
    let initial_sequence = 0x4e53_0000u32
        ^ u32::from_be_bytes(local_ip)
        ^ ((local_port as u32) << 8)
        ^ destination_port as u32;
    let generation = user_tcp_next_generation(user_tcp_socket(slot_index).generation);
    let handle = USER_TCP_HANDLE_MAGIC | (generation << 8) | (slot_index as u64 + 1);
    let mut connection = TcpControlBlock::new();
    connection.state = TcpState::SynSent;
    connection.initial_sequence = initial_sequence;
    connection.local_ip = local_ip;
    connection.remote_ip = target;
    connection.next_hop = next_hop;
    connection.local_port = local_port;
    connection.remote_port = destination_port;
    connection.send_unacknowledged = initial_sequence;
    connection.send_next = initial_sequence;
    {
        let socket = user_tcp_socket_mut(slot_index);
        socket.owner_task = owner_task;
        socket.handle = handle;
        socket.generation = generation;
        socket.in_use = true;
        socket.send_closed = false;
        socket.received_total = 0;
        socket.connection = connection;
    }

    crate::serial_write(b"NORTHSTAR_NET_TCP_USER_CONNECT_START task=");
    crate::serial_write_u32(owner_task);
    crate::serial_write(b" slot=");
    crate::serial_write_u32(slot_index as u32);
    crate::serial_write(b" local=");
    write_ipv4(local_ip);
    crate::serial_write(b" remote=");
    write_ipv4(target);
    crate::serial_write(b" port=");
    crate::serial_write_u32(destination_port as u32);
    crate::serial_write(b" handle=");
    crate::serial_write_hex(handle);
    crate::serial_write(b"\r\n");

    let saved = unsafe { user_tcp_activate(slot_index) };
    let result = match tcp_queue_pending(tcp::SYN, &[])
        .and_then(|_| tcp_send_pending())
        .and_then(|_| tcp_wait_for_state(TcpState::Established))
    {
        Ok(()) => {
            crate::serial_write(
                b"NORTHSTAR_NET_TCP_USER_CONNECTED state=established checksum=valid\r\n",
            );
            Ok(())
        }
        Err(failure) => Err(tcp_fail(failure, b"user_handshake")),
    };
    unsafe { user_tcp_deactivate(slot_index, saved) };
    if let Err(error) = result {
        let generation = user_tcp_socket(slot_index).generation;
        user_tcp_socket_reset(slot_index, generation);
        return error;
    }
    handle as i64
}

/// Send one bounded chunk (up to 8 KiB per call) through a task-owned socket.
pub fn tcp_socket_send(owner_task: u32, handle: u64, payload: &[u8]) -> i64 {
    if payload.is_empty() {
        return ERROR_INVALID_ARGUMENT;
    }
    if payload.len() > tcp::MAX_STREAM_BYTES {
        return ERROR_MESSAGE_TOO_LARGE;
    }
    let index = match user_tcp_socket_index(owner_task, handle) {
        Ok(index) => index,
        Err(error) => return error,
    };
    let socket = user_tcp_socket(index);
    if socket.send_closed
        || !(socket.connection.state == TcpState::Established
            || (socket.connection.server_side && socket.connection.state == TcpState::CloseWait))
    {
        return ERROR_INVALID_ARGUMENT;
    }
    let saved = unsafe { user_tcp_activate(index) };
    let result = match tcp_send_stream(payload) {
        Ok(segments) => {
            crate::serial_write(b"NORTHSTAR_NET_TCP_USER_TX bytes=");
            crate::serial_write_u32(payload.len() as u32);
            crate::serial_write(b" segments=");
            crate::serial_write_u32(segments as u32);
            crate::serial_write(b" mss=64 acknowledged=all\r\n");
            payload.len() as i64
        }
        Err(failure) => tcp_fail(failure, b"user_send"),
    };
    unsafe { user_tcp_deactivate(index, saved) };
    if result < 0 {
        tcp_socket_cleanup_slot(index, true);
    }
    result
}

pub fn tcp_socket_shutdown_write(owner_task: u32, handle: u64) -> i64 {
    let index = match user_tcp_socket_index(owner_task, handle) {
        Ok(index) => index,
        Err(error) => return error,
    };
    if user_tcp_socket(index).send_closed {
        return 0;
    }
    let saved = unsafe { user_tcp_activate(index) };
    let result = (|| {
        let state = unsafe { (*addr_of!(TCP_CONNECTION)).state };
        let fin_state = match state {
            TcpState::Established => TcpState::FinWait1,
            TcpState::CloseWait => TcpState::LastAck,
            TcpState::FinWait1 | TcpState::FinWait2 | TcpState::Closing | TcpState::LastAck => {
                state
            }
            _ => return Err(ERROR_INVALID_ARGUMENT),
        };
        if !matches!(
            state,
            TcpState::FinWait1 | TcpState::FinWait2 | TcpState::Closing | TcpState::LastAck
        ) {
            tcp_wait_for_pending_clear()
                .and_then(|_| tcp_wait_for_fin_window())
                .map_err(|failure| tcp_fail(failure, b"user_fin_window"))?;
            unsafe { (*addr_of_mut!(TCP_CONNECTION)).state = fin_state };
            tcp_queue_pending(tcp::FIN | tcp::ACK, &[])
                .and_then(|_| tcp_send_pending())
                .map_err(|failure| tcp_fail(failure, b"user_fin_send"))?;
        }
        if unsafe { (*addr_of!(TCP_CONNECTION)).pending } {
            tcp_wait_for_pending_clear().map_err(|failure| tcp_fail(failure, b"user_fin_ack"))?;
        }
        Ok(())
    })();
    unsafe { user_tcp_deactivate(index, saved) };
    match result {
        Ok(()) => {
            user_tcp_socket_mut(index).send_closed = true;
            0
        }
        Err(error) => error,
    }
}

/// Wait until at least `minimum` contiguous bytes are queued, or the peer has sent FIN.
pub fn tcp_socket_wait_receive_available(owner_task: u32, handle: u64, minimum: usize) -> i64 {
    if minimum > tcp::MAX_STREAM_BYTES {
        return ERROR_MESSAGE_TOO_LARGE;
    }
    let index = match user_tcp_socket_index(owner_task, handle) {
        Ok(index) => index,
        Err(error) => return error,
    };
    let saved = unsafe { user_tcp_activate(index) };
    let wait_result = tcp_wait_for_receive_bytes(minimum)
        .map_err(|failure| tcp_fail(failure, b"user_receive_wait"));
    let available = unsafe { (*addr_of!(TCP_CONNECTION)).received_length };
    unsafe { user_tcp_deactivate(index, saved) };
    match wait_result {
        Ok(()) => available as i64,
        Err(error) => error,
    }
}

/// Copy currently queued stream bytes without consuming them. The caller commits only
/// after the copy to its user buffer succeeds.
pub fn tcp_socket_receive_peek(owner_task: u32, handle: u64, output: &mut [u8]) -> i64 {
    if output.is_empty() {
        return 0;
    }
    if output.len() > tcp::MAX_STREAM_BYTES {
        return ERROR_MESSAGE_TOO_LARGE;
    }
    let index = match user_tcp_socket_index(owner_task, handle) {
        Ok(index) => index,
        Err(error) => return error,
    };
    let saved = unsafe { user_tcp_activate(index) };
    let wait_result =
        tcp_wait_for_receive_bytes(1).map_err(|failure| tcp_fail(failure, b"user_receive"));
    let available = unsafe { (*addr_of!(TCP_CONNECTION)).received_length };
    let peer_fin = unsafe { (*addr_of!(TCP_CONNECTION)).peer_fin };
    unsafe { user_tcp_deactivate(index, saved) };
    if let Err(error) = wait_result {
        return error;
    }
    let length = available.min(output.len());
    if length == 0 && !peer_fin {
        return ERROR_IO;
    }
    output[..length].copy_from_slice(&user_tcp_socket(index).received_payload[..length]);
    length as i64
}

/// Commit a successful user copy, slide the bounded receive buffer, and immediately
/// advertise the newly available receive window in a real ACK-only segment.
pub fn tcp_socket_receive_commit(owner_task: u32, handle: u64, consumed: usize) -> i64 {
    if consumed == 0 {
        return 0;
    }
    let index = match user_tcp_socket_index(owner_task, handle) {
        Ok(index) => index,
        Err(error) => return error,
    };
    let saved = unsafe { user_tcp_activate(index) };
    let consume_result = unsafe {
        let connection = &mut *addr_of_mut!(TCP_CONNECTION);
        let socket = user_tcp_socket_mut(index);
        connection.receive_reassembly.consume_prefix(
            consumed,
            &mut socket.received_payload,
            tcp::MAX_STREAM_BYTES,
            &mut connection.receive_next,
            &mut connection.received_length,
            connection.peer_fin,
        )
    };
    if consume_result.is_err() {
        unsafe { user_tcp_deactivate(index, saved) };
        return ERROR_INVALID_ARGUMENT;
    }
    let (window, acknowledgement, peer_fin, total) = unsafe {
        let connection = &*addr_of!(TCP_CONNECTION);
        (
            tcp_receive_window(connection),
            connection.receive_next,
            connection.peer_fin,
            user_tcp_socket(index).received_total,
        )
    };
    let ack_result = tcp_send_ack();
    unsafe { user_tcp_deactivate(index, saved) };
    crate::serial_write(b"NORTHSTAR_NET_TCP_USER_RX bytes=");
    crate::serial_write_u32(consumed as u32);
    crate::serial_write(b" total=");
    crate::serial_write_u32(total as u32);
    crate::serial_write(b" checksum=valid sequence=contiguous\r\n");
    match ack_result {
        Ok(()) => {
            crate::serial_write(b"NORTHSTAR_NET_TCP_USER_WINDOW_UPDATE consumed=");
            crate::serial_write_u32(consumed as u32);
            crate::serial_write(b" advertised=");
            crate::serial_write_u32(window as u32);
            crate::serial_write(b" ack=");
            crate::serial_write_u32(acknowledgement);
            crate::serial_write(b" fin=");
            crate::serial_write_byte(if peer_fin { b'1' } else { b'0' });
            crate::serial_write(b"\r\n");
        }
        Err(failure) => {
            crate::serial_write(b"NORTHSTAR_NET_TCP_USER_WINDOW_UPDATE_SEND_FAILED consumed=");
            crate::serial_write_u32(consumed as u32);
            crate::serial_write(b" advertised=");
            crate::serial_write_u32(window as u32);
            crate::serial_write(b" ack=");
            crate::serial_write_u32(acknowledgement);
            crate::serial_write(b" failure=");
            match failure {
                TcpFailure::Refused => crate::serial_write(b"refused"),
                TcpFailure::Reset => crate::serial_write(b"reset"),
                TcpFailure::Timeout => crate::serial_write(b"timeout"),
                TcpFailure::Protocol => crate::serial_write(b"protocol"),
                TcpFailure::Io => crate::serial_write(b"io"),
            }
            crate::serial_write(b"\r\n");
        }
    }
    // The copy and buffer commit already succeeded. Never report a negative receive
    // length after delivering those bytes; a later duplicate segment can trigger ACK.
    consumed as i64
}

/// Close a task-owned socket and release its fixed slot. On unexpected task exit,
/// tcp_socket_cleanup sends a best-effort RST and releases the same state idempotently.
pub fn tcp_socket_close(owner_task: u32, handle: u64) -> i64 {
    let index = match user_tcp_socket_index(owner_task, handle) {
        Ok(index) => index,
        Err(error) => return error,
    };
    let mut result = 0;
    if !user_tcp_socket(index).send_closed {
        let shutdown = tcp_socket_shutdown_write(owner_task, handle);
        if shutdown < 0 {
            result = shutdown;
        }
    }
    if result == 0 && !user_tcp_socket(index).connection.peer_fin {
        let saved = unsafe { user_tcp_activate(index) };
        let wait = tcp_wait_for_peer_fin().map_err(|failure| tcp_fail(failure, b"user_close"));
        unsafe { user_tcp_deactivate(index, saved) };
        if let Err(error) = wait {
            result = error;
        }
    }
    if result == 0 {
        tcp_time_wait_store(index);
    }
    tcp_socket_cleanup_slot(index, result != 0);
    result
}

fn tcp_time_wait_store(index: usize) {
    tcp_time_wait_store_connection(&user_tcp_socket(index).connection);
}

fn tcp_time_wait_store_connection(connection: &TcpControlBlock) {
    let Some(now) = monotonic_ticks() else {
        return;
    };
    if !connection.peer_fin {
        return;
    }
    let record = TcpTimeWait {
        in_use: true,
        local_ip: connection.local_ip,
        remote_ip: connection.remote_ip,
        next_hop: connection.next_hop,
        local_port: connection.local_port,
        remote_port: connection.remote_port,
        send_next: connection.send_next,
        receive_next: connection.receive_next,
        expires_at: now.saturating_add(TCP_TIME_WAIT_TICKS),
    };
    unsafe {
        let slots = &mut *addr_of_mut!(TCP_TIME_WAIT);
        let index = slots
            .iter()
            .position(|slot| {
                !slot.in_use
                    || slot.expires_at <= now
                    || (slot.local_ip == record.local_ip
                        && slot.remote_ip == record.remote_ip
                        && slot.local_port == record.local_port
                        && slot.remote_port == record.remote_port)
            })
            .unwrap_or_else(|| usize::from(slots[1].expires_at < slots[0].expires_at));
        slots[index] = record;
    }
}

fn tcp_time_wait_handle_segment(
    source_ip: [u8; 4],
    destination_ip: [u8; 4],
    segment: TcpSegment<'_>,
    source_mac: [u8; 6],
) -> bool {
    let now = monotonic_ticks().unwrap_or(0);
    let record = unsafe {
        let slots = &mut *addr_of_mut!(TCP_TIME_WAIT);
        let mut found = None;
        for slot in slots.iter_mut() {
            if slot.in_use && slot.expires_at <= now {
                slot.in_use = false;
            }
            if slot.in_use
                && slot.local_ip == destination_ip
                && slot.remote_ip == source_ip
                && slot.local_port == segment.destination_port
                && slot.remote_port == segment.source_port
            {
                found = Some(*slot);
                break;
            }
        }
        found
    };
    let Some(record) = record else {
        return false;
    };
    let has_fin = segment.flags & tcp::FIN != 0;
    if segment.payload.is_empty() && !has_fin {
        return true;
    }
    let sequence_end = segment
        .sequence
        .wrapping_add(segment.payload.len() as u32)
        .wrapping_add(has_fin as u32);
    let behind_receive_edge = record.receive_next.wrapping_sub(sequence_end) < (1 << 31);
    if segment.flags & tcp::ACK == 0
        || !behind_receive_edge
        || segment.acknowledgement != record.send_next
        || unsafe { network_stack_mut().arp_lookup(record.next_hop) } != Some(source_mac)
    {
        return true;
    }
    if has_fin && sequence_end == record.receive_next {
        unsafe {
            let slots = &mut *addr_of_mut!(TCP_TIME_WAIT);
            if let Some(slot) = slots.iter_mut().find(|slot| {
                slot.in_use
                    && slot.local_ip == record.local_ip
                    && slot.remote_ip == record.remote_ip
                    && slot.local_port == record.local_port
                    && slot.remote_port == record.remote_port
            }) {
                slot.expires_at = now.saturating_add(TCP_TIME_WAIT_TICKS);
            }
        }
    }

    let saved = unsafe {
        let saved = addr_of!(TCP_CONNECTION).read();
        let active_slot = addr_of!(TCP_ACTIVE_USER_SLOT).read();
        let mut response = TcpControlBlock::new();
        response.state = TcpState::TimeWait;
        response.local_ip = record.local_ip;
        response.remote_ip = record.remote_ip;
        response.next_hop = record.next_hop;
        response.local_port = record.local_port;
        response.remote_port = record.remote_port;
        response.send_next = record.send_next;
        response.receive_next = record.receive_next;
        addr_of_mut!(TCP_CONNECTION).write(response);
        addr_of_mut!(TCP_ACTIVE_USER_SLOT).write(None);
        (saved, active_slot)
    };
    let result = tcp_send_ack();
    unsafe {
        addr_of_mut!(TCP_CONNECTION).write(saved.0);
        addr_of_mut!(TCP_ACTIVE_USER_SLOT).write(saved.1);
    }
    if result.is_ok() {
        crate::serial_write(b"NORTHSTAR_NET_TCP_TIME_WAIT_ACK port=");
        crate::serial_write_u32(record.local_port as u32);
        crate::serial_write(b"\r\n");
    }
    true
}

/// Close a listener handle. Accepted connections remain independent socket handles.
pub fn tcp_socket_close_listener(owner_task: u32, handle: u64) -> i64 {
    if let Err(error) = user_tcp_listener_index(owner_task, handle) {
        return error;
    }
    let listener = unsafe { addr_of!(USER_TCP_LISTENER).read() };
    tcp_server::stop_user_listener();
    unsafe {
        addr_of_mut!(USER_TCP_LISTENER).write(UserTcpListener {
            generation: listener.generation,
            ..UserTcpListener::new()
        });
    }
    0
}

fn tcp_socket_cleanup_slot(index: usize, abort: bool) {
    if !user_tcp_socket(index).in_use {
        return;
    }
    if abort && user_tcp_socket(index).connection.state != TcpState::Closed {
        let saved = unsafe { user_tcp_activate(index) };
        let connection = unsafe { addr_of!(TCP_CONNECTION).read() };
        let _ = tcp_send_packet(
            connection.send_next,
            connection.receive_next,
            tcp::RST | tcp::ACK,
            0,
            &[],
        );
        unsafe { user_tcp_deactivate(index, saved) };
    }
    let generation = user_tcp_socket(index).generation;
    user_tcp_socket_reset(index, generation);
}

/// Idempotently release every socket owned by a task on exit, fault, terminate or reap.
pub fn tcp_socket_cleanup(owner_task: u32) {
    for index in 0..USER_TCP_SOCKET_COUNT {
        if user_tcp_socket(index).in_use && user_tcp_socket(index).owner_task == owner_task {
            tcp_socket_cleanup_slot(index, true);
        }
    }
    let listener = unsafe { addr_of!(USER_TCP_LISTENER).read() };
    if listener.in_use && listener.owner_task == owner_task {
        crate::serial_write(b"NORTHSTAR_NET_TCP_USER_LISTENER_CLEANUP task=");
        crate::serial_write_u32(owner_task);
        crate::serial_write(b" port=");
        crate::serial_write_u32(listener.port as u32);
        crate::serial_write(b" listening=");
        crate::serial_write_u32(u32::from(listener.listening));
        crate::serial_write(b"\r\n");
        tcp_server::stop_user_listener();
        unsafe {
            addr_of_mut!(USER_TCP_LISTENER).write(UserTcpListener {
                generation: listener.generation,
                ..UserTcpListener::new()
            });
        }
    }
}

pub fn tcp_user_api_slots_free() -> bool {
    (0..USER_TCP_SOCKET_COUNT).all(|index| !user_tcp_socket(index).in_use)
        && !unsafe { addr_of!(USER_TCP_LISTENER).read() }.in_use
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum TcpWaitCondition {
    State(TcpState),
    PendingClear,
}

fn tcp_resolve_neighbor(next_hop: [u8; 4]) -> Result<(), i64> {
    let mut requests = 0usize;
    let mut frames_seen = 0usize;
    for poll in 0..TCP_ARP_POLL_LIMIT {
        if unsafe { network_stack_mut().arp_lookup(next_hop).is_some() } {
            return Ok(());
        }
        if poll % ARP_RETRY_POLLS == 0 && requests < MAX_ARP_REQUESTS {
            let length = match unsafe {
                network_stack_mut().build_arp_request(next_hop, &mut *addr_of_mut!(TRANSMIT_BUFFER))
            } {
                Ok(length) => length,
                Err(_) => return Err(ERROR_IO),
            };
            if let Err(error) =
                unsafe { send_frame_fragmented(&(&*addr_of!(TRANSMIT_BUFFER))[..length]) }
            {
                report_tcp_io_error(error);
                return Err(ERROR_IO);
            }
            requests += 1;
        }
        match poll_once() {
            Ok(Some(_)) => frames_seen = frames_seen.saturating_add(1),
            Ok(None) => {}
            Err(error) => {
                report_tcp_io_error(error);
                return Err(ERROR_IO);
            }
        }
        core::hint::spin_loop();
    }
    crate::serial_write(b"NORTHSTAR_NET_TCP_ARP_TIMEOUT next_hop=");
    write_ipv4(next_hop);
    crate::serial_write(b" requests=");
    crate::serial_write_u32(requests as u32);
    crate::serial_write(b" frames_seen=");
    crate::serial_write_u32(frames_seen as u32);
    crate::serial_write(b" polls=");
    crate::serial_write_u32(TCP_ARP_POLL_LIMIT as u32);
    crate::serial_write(b"\r\n");
    Err(ERROR_TIMEOUT)
}

fn tcp_queue_pending(flags: u8, payload: &[u8]) -> Result<(), TcpFailure> {
    if payload.len() > tcp::MSS_BYTES {
        return Err(TcpFailure::Protocol);
    }
    unsafe {
        let connection = &mut *addr_of_mut!(TCP_CONNECTION);
        if connection.state == TcpState::Closed || connection.send_window.available_slots() == 0 {
            return Err(TcpFailure::Protocol);
        }
        let was_empty = connection.send_window.is_empty();
        let sequence = connection.send_next;
        connection
            .send_window
            .queue(sequence, flags, payload)
            .map_err(|_| TcpFailure::Protocol)?;
        let consumed = payload.len() as u32
            + u32::from(flags & tcp::SYN != 0)
            + u32::from(flags & tcp::FIN != 0);
        if let Some(last_byte) = payload.last() {
            connection.last_sent_byte = Some(*last_byte);
        }
        connection.pending = true;
        connection.send_next = connection.send_next.wrapping_add(consumed);
        if was_empty {
            connection.retries = 0;
        }
    }
    Ok(())
}

fn tcp_send_window_segment(index: usize) -> Result<(), TcpFailure> {
    tcp_send_window_segment_with_rtt(index, true)
}

fn tcp_send_window_probe(index: usize) -> Result<(), TcpFailure> {
    tcp_send_window_segment_with_rtt(index, false)
}

fn tcp_send_window_segment_with_rtt(
    index: usize,
    rtt_sample_eligible: bool,
) -> Result<(), TcpFailure> {
    let (segment, acknowledgement, window, arm_rto) = unsafe {
        let connection = &*addr_of!(TCP_CONNECTION);
        let segment = connection
            .send_window
            .segment(index)
            .ok_or(TcpFailure::Protocol)?;
        (
            segment,
            if segment.flags & tcp::ACK != 0 {
                connection.receive_next
            } else {
                0
            },
            tcp_receive_window(connection),
            tcp::should_arm_retransmission_timer(segment.flags, connection.peer_window),
        )
    };
    tcp_send_packet(
        segment.sequence,
        acknowledgement,
        segment.flags,
        window,
        &segment.payload[..segment.length],
    )?;
    let now_ticks = tcp_current_ticks()?;
    unsafe {
        let connection = &mut *addr_of_mut!(TCP_CONNECTION);
        connection
            .send_window
            .mark_transmitted(index, now_ticks, rtt_sample_eligible)
            .map_err(|_| TcpFailure::Protocol)?;
        if arm_rto {
            connection.retransmission_timer.start_if_stopped(now_ticks);
        }
    }
    Ok(())
}

fn tcp_send_pending() -> Result<(), TcpFailure> {
    let count = unsafe { (*addr_of!(TCP_CONNECTION)).send_window.len() };
    if count == 0 {
        return Err(TcpFailure::Protocol);
    }
    for index in 0..count {
        tcp_send_window_segment(index)?;
    }
    Ok(())
}

fn tcp_send_ack() -> Result<(), TcpFailure> {
    let (sequence, acknowledgement, window) = unsafe {
        let connection = &*addr_of!(TCP_CONNECTION);
        (
            connection.send_next,
            connection.receive_next,
            tcp_receive_window(connection),
        )
    };
    tcp_send_packet(sequence, acknowledgement, tcp::ACK, window, &[])
}

fn tcp_receive_window(connection: &TcpControlBlock) -> u16 {
    let capacity = if unsafe { addr_of!(TCP_ACTIVE_USER_SLOT).read() }.is_some() {
        tcp::MAX_STREAM_BYTES
    } else {
        tcp::MAX_SHELL_STREAM_BYTES
    };
    // The receive right edge is capacity bytes beyond the rebased stream origin.
    // Out-of-order bytes occupy slots inside that edge; counting them again would
    // shrink the window on otherwise identical duplicate ACKs and suppress recovery.
    tcp::advertised_receive_window(capacity, connection.received_length)
}

fn tcp_send_packet(
    sequence: u32,
    acknowledgement: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Result<(), TcpFailure> {
    let (local_ip, remote_ip, next_hop, local_port, remote_port) = unsafe {
        let connection = &*addr_of!(TCP_CONNECTION);
        (
            connection.local_ip,
            connection.remote_ip,
            connection.next_hop,
            connection.local_port,
            connection.remote_port,
        )
    };
    let (local_mac, remote_mac) = {
        let stack = unsafe { network_stack_mut() };
        let Some(remote_mac) = stack.arp_lookup(next_hop) else {
            return Err(TcpFailure::Protocol);
        };
        (stack.local_mac(), remote_mac)
    };
    let output = unsafe { &mut *addr_of_mut!(TRANSMIT_BUFFER) };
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
    if frame_length > output.len() || ip_length > network::ETHERNET_MTU {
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
    send_frame_fragmented(&output[..frame_length]).map_err(|error| {
        report_tcp_io_error(error);
        TcpFailure::Io
    })
}

fn tcp_wait_for(condition: TcpWaitCondition) -> Result<(), TcpFailure> {
    let mut now_ticks = tcp_current_ticks()?;
    let (mut timer_started_at, mut rto_ticks, mut retries, persist_wait) = unsafe {
        let connection = &*addr_of!(TCP_CONNECTION);
        let oldest_segment = connection.send_window.segment(0);
        let persist_wait = condition == TcpWaitCondition::PendingClear
            && connection.peer_window == 0
            && connection.pending
            && oldest_segment.is_some_and(|segment| {
                segment.length != 0 && connection.persist_probe_sequence == Some(segment.sequence)
            });
        (
            connection.retransmission_timer.started_at_ticks(),
            connection.retransmission_timer.rto_ticks(),
            connection.retries,
            persist_wait,
        )
    };
    let mut persist_wait_started_at = persist_wait.then_some(now_ticks);
    let mut deadline = now_ticks.saturating_add(if timer_started_at.is_some() {
        tcp::retry_lifetime_ticks(rto_ticks, retries, tcp::MAX_RETRANSMISSIONS)
    } else {
        tcp::MAX_RETRY_LIFETIME_TICKS
    });
    loop {
        let (
            failure,
            ready,
            current_started_at,
            current_rto_ticks,
            current_retries,
            current_persist_wait,
        ) = unsafe {
            let connection = &*addr_of!(TCP_CONNECTION);
            let ready = match condition {
                TcpWaitCondition::State(state) => connection.state == state,
                TcpWaitCondition::PendingClear => !connection.pending,
            };
            let oldest_segment = connection.send_window.segment(0);
            let persist_wait = condition == TcpWaitCondition::PendingClear
                && connection.peer_window == 0
                && connection.pending
                && oldest_segment.is_some_and(|segment| {
                    segment.length != 0
                        && connection.persist_probe_sequence == Some(segment.sequence)
                });
            (
                connection.failure,
                ready,
                connection.retransmission_timer.started_at_ticks(),
                connection.retransmission_timer.rto_ticks(),
                connection.retries,
                persist_wait,
            )
        };
        if let Some(failure) = failure {
            return Err(failure);
        }
        if ready {
            return Ok(());
        }
        now_ticks = tcp_current_ticks()?;
        if (current_started_at, current_rto_ticks, current_retries)
            != (timer_started_at, rto_ticks, retries)
        {
            timer_started_at = current_started_at;
            rto_ticks = current_rto_ticks;
            retries = current_retries;
            deadline = now_ticks.saturating_add(if timer_started_at.is_some() {
                tcp::retry_lifetime_ticks(rto_ticks, retries, tcp::MAX_RETRANSMISSIONS)
            } else {
                tcp::MAX_RETRY_LIFETIME_TICKS
            });
        }
        if current_persist_wait {
            let since = *persist_wait_started_at.get_or_insert(now_ticks);
            if now_ticks.saturating_sub(since) >= TCP_PERSIST_WAIT_TICKS {
                return Err(TcpFailure::Timeout);
            }
        } else {
            persist_wait_started_at = None;
            if now_ticks >= deadline {
                return Err(TcpFailure::Timeout);
            }
        }
        tcp_poll_step()?;
    }
}

fn tcp_wait_for_state(state: TcpState) -> Result<(), TcpFailure> {
    tcp_wait_for(TcpWaitCondition::State(state))
}

fn tcp_wait_for_pending_clear() -> Result<(), TcpFailure> {
    tcp_wait_for(TcpWaitCondition::PendingClear)
}

fn tcp_send_window_available(connection: &TcpControlBlock) -> usize {
    let outstanding = connection
        .send_next
        .wrapping_sub(connection.send_unacknowledged) as usize;
    tcp::SEND_WINDOW_BYTES
        .saturating_sub(outstanding)
        .min((connection.peer_window as usize).saturating_sub(outstanding))
        .min(connection.congestion.available_bytes(outstanding))
}

fn tcp_wait_for_fin_window() -> Result<(), TcpFailure> {
    let started_ticks = tcp_current_ticks()?;
    let deadline = started_ticks.saturating_add(TCP_PERSIST_WAIT_TICKS);
    loop {
        let now_ticks = tcp_current_ticks()?;
        let (can_send_fin, fin_probe) = unsafe {
            let connection = &mut *addr_of_mut!(TCP_CONNECTION);
            if connection.peer_window == 0 && connection.last_sent_byte.is_some() {
                if !connection.persist_timer.is_armed() {
                    let initial_interval = connection.retransmission_timer.rto_ticks();
                    connection.persist_timer.arm(now_ticks, initial_interval);
                }
            } else if connection.peer_window != 0 && connection.persist_timer.is_armed() {
                connection.persist_timer.reset();
            }
            let can_send_fin = !connection.pending
                && connection.send_window.available_slots() != 0
                && tcp_send_window_available(connection) != 0;
            let fin_probe =
                if connection.peer_window == 0 && connection.persist_timer.probe_due(now_ticks) {
                    connection.last_sent_byte.map(|last_byte| {
                        let probe = (
                            connection.send_next.wrapping_sub(1),
                            connection.receive_next,
                            tcp_receive_window(connection),
                            last_byte,
                            connection.persist_timer.interval_ticks(),
                        );
                        connection.persist_timer.record_probe(now_ticks);
                        probe
                    })
                } else {
                    None
                };
            (can_send_fin, fin_probe)
        };
        if can_send_fin {
            return Ok(());
        }
        if now_ticks >= deadline {
            return Err(TcpFailure::Timeout);
        }
        if let Some((sequence, acknowledgement, window, last_byte, interval)) = fin_probe {
            crate::serial_write(b"NORTHSTAR_NET_TCP_FIN_PERSIST_PROBE side=client seq=");
            crate::serial_write_u32(sequence);
            crate::serial_write(b" interval_ticks=");
            crate::serial_write_u32(interval as u32);
            crate::serial_write(b"\r\n");
            tcp_send_packet(sequence, acknowledgement, tcp::ACK, window, &[last_byte])?;
        }
        tcp_poll_step()?;
    }
}

pub(super) fn tcp_send_segment_length(
    connection: &TcpControlBlock,
    available_bytes: usize,
    remaining_bytes: usize,
) -> usize {
    let desired = tcp::MSS_BYTES.min(remaining_bytes);
    if desired == 0 || available_bytes == 0 {
        return 0;
    }
    if available_bytes >= desired {
        return desired;
    }
    let outstanding = connection
        .send_next
        .wrapping_sub(connection.send_unacknowledged) as usize;
    let fixed_available = tcp::SEND_WINDOW_BYTES.saturating_sub(outstanding);
    let peer_available = (connection.peer_window as usize).saturating_sub(outstanding);
    if fixed_available < desired || peer_available < desired {
        available_bytes.min(desired)
    } else {
        0
    }
}

pub(super) fn tcp_report_congestion(
    side: &[u8],
    slot: Option<usize>,
    event: &[u8],
    connection: &TcpControlBlock,
    bytes: usize,
) {
    crate::serial_write(b"NORTHSTAR_NET_TCP_CWND side=");
    crate::serial_write(side);
    if let Some(slot) = slot {
        crate::serial_write(b" slot=");
        crate::serial_write_u32(slot as u32);
    }
    crate::serial_write(b" local_port=");
    crate::serial_write_u32(connection.local_port as u32);
    crate::serial_write(b" remote_port=");
    crate::serial_write_u32(connection.remote_port as u32);
    crate::serial_write(b" event=");
    crate::serial_write(event);
    crate::serial_write(b" cwnd=");
    crate::serial_write_u32(connection.congestion.congestion_window() as u32);
    crate::serial_write(b" ssthresh=");
    crate::serial_write_u32(connection.congestion.slow_start_threshold() as u32);
    crate::serial_write(b" flight=");
    crate::serial_write_u32(connection.send_window.data_bytes_in_flight() as u32);
    crate::serial_write(b" bytes=");
    crate::serial_write_u32(bytes as u32);
    crate::serial_write(b"\r\n");
}

fn tcp_send_stream(payload: &[u8]) -> Result<usize, TcpFailure> {
    tcp_send_stream_inner(payload, false)
}

/// Send a one-shot request, then half-close only when the peer has sequence space
/// for a standalone FIN.
fn tcp_send_stream_with_fin(payload: &[u8]) -> Result<usize, TcpFailure> {
    tcp_send_stream_inner(payload, true)
}

/// Fill a fixed-capacity flight up to the peer's currently advertised window.
/// Zero-window waits, retransmission, and cumulative-ACK progress remain bounded.
fn tcp_send_stream_inner(payload: &[u8], close_after_send: bool) -> Result<usize, TcpFailure> {
    if payload.is_empty() || payload.len() > tcp::MAX_STREAM_BYTES {
        return Err(TcpFailure::Protocol);
    }
    let mut offset = 0usize;
    let mut segments = 0usize;
    let mut persist_blocked_since = None;
    while offset < payload.len() {
        let now_ticks = tcp_current_ticks()?;
        let (mut window_bytes, mut available_slots, peer_window, persist_due, persist_interval) = unsafe {
            let connection = &mut *addr_of_mut!(TCP_CONNECTION);
            if connection.peer_window == 0 {
                let initial_interval = connection.retransmission_timer.rto_ticks();
                connection.persist_timer.arm(now_ticks, initial_interval);
            }
            let connection = &*addr_of!(TCP_CONNECTION);
            (
                tcp_send_window_available(connection),
                connection.send_window.available_slots(),
                connection.peer_window,
                connection.persist_timer.probe_due(now_ticks),
                connection.persist_timer.interval_ticks(),
            )
        };
        if window_bytes == 0 || available_slots == 0 {
            if peer_window == 0 {
                let since = *persist_blocked_since.get_or_insert(now_ticks);
                if now_ticks.saturating_sub(since) >= TCP_PERSIST_WAIT_TICKS {
                    return Err(TcpFailure::Timeout);
                }
            } else {
                persist_blocked_since = None;
                if !unsafe { (*addr_of!(TCP_CONNECTION)).pending } {
                    return Err(TcpFailure::Protocol);
                }
                tcp_wait_for_pending_clear()?;
                continue;
            }
        } else {
            persist_blocked_since = None;
        }
        if peer_window == 0 {
            let can_probe = unsafe {
                let connection = &*addr_of!(TCP_CONNECTION);
                connection.send_window.is_empty() && connection.send_window.available_slots() != 0
            };
            if persist_due && can_probe {
                let end = offset + 1;
                let flags = tcp::ACK | if end == payload.len() { tcp::PSH } else { 0 };
                tcp_queue_pending(flags, &payload[offset..end])?;
                let sequence = unsafe {
                    let connection = &*addr_of!(TCP_CONNECTION);
                    connection.send_window.segment(0).unwrap().sequence
                };
                unsafe {
                    let connection = &mut *addr_of_mut!(TCP_CONNECTION);
                    connection.persist_timer.record_probe(now_ticks);
                    connection.persist_probe_sequence = Some(sequence);
                }
                crate::serial_write(b"NORTHSTAR_NET_TCP_PERSIST_PROBE side=client seq=");
                crate::serial_write_u32(sequence);
                crate::serial_write(b" interval_ticks=");
                crate::serial_write_u32(persist_interval as u32);
                crate::serial_write(b"\r\n");
                tcp_send_window_probe(0)?;
                offset = end;
                segments += 1;
                continue;
            }
        }
        while offset < payload.len() && window_bytes != 0 && available_slots != 0 {
            let connection = unsafe { &*addr_of!(TCP_CONNECTION) };
            let length = tcp_send_segment_length(
                connection,
                window_bytes,
                payload.len().saturating_sub(offset),
            );
            if length == 0 {
                break;
            }
            let end = offset + length;
            let flags = tcp::ACK | if end == payload.len() { tcp::PSH } else { 0 };
            tcp_queue_pending(flags, &payload[offset..end])?;
            let index = unsafe { (*addr_of!(TCP_CONNECTION)).send_window.len() - 1 };
            tcp_send_window_segment(index)?;
            let connection = unsafe { &*addr_of!(TCP_CONNECTION) };
            tcp_report_congestion(b"client", None, b"new_data", connection, length);
            offset = end;
            segments += 1;
            available_slots -= 1;
            window_bytes -= length;
        }
        if offset < payload.len() {
            tcp_poll_step()?;
        }
    }
    tcp_wait_for_pending_clear()?;
    if close_after_send {
        tcp_wait_for_fin_window()?;
        unsafe {
            let connection = &mut *addr_of_mut!(TCP_CONNECTION);
            connection.state = if connection.state == TcpState::CloseWait {
                TcpState::LastAck
            } else {
                TcpState::FinWait1
            };
        }
        tcp_queue_pending(tcp::FIN | tcp::ACK, &[])?;
        tcp_send_pending()?;
        tcp_wait_for_pending_clear()?;
    }
    unsafe { (*addr_of_mut!(TCP_CONNECTION)).persist_timer.reset() };
    Ok(segments)
}

fn tcp_wait_for_peer_fin() -> Result<(), TcpFailure> {
    // Bound silence by two maximum persist intervals, then extend by one full
    // retry lifetime for each peer progress event, capped to the stream size.
    let started_ticks = tcp_current_ticks()?;
    let max_segments = tcp::MAX_STREAM_BYTES.div_ceil(tcp::MSS_BYTES) as u64;
    let hard_deadline = started_ticks
        .saturating_add(tcp::TCP_MAX_RETRY_LIFETIME_TICKS.saturating_mul(max_segments + 1));
    let mut deadline = started_ticks
        .saturating_add(TCP_PERSIST_WAIT_TICKS)
        .min(hard_deadline);
    let mut observed_segments = 0u64;
    let mut observed_peer_activity =
        unsafe { (*addr_of!(TCP_CONNECTION)).peer_activity_generation };

    loop {
        let (failure, peer_fin, received_length, peer_activity_generation) = unsafe {
            let connection = &*addr_of!(TCP_CONNECTION);
            (
                connection.failure,
                connection.peer_fin,
                connection.received_length,
                connection.peer_activity_generation,
            )
        };
        if let Some(failure) = failure {
            return Err(failure);
        }
        if peer_fin {
            return Ok(());
        }
        let now_ticks = tcp_current_ticks()?;
        if now_ticks >= deadline {
            return Err(TcpFailure::Timeout);
        }

        let received_segments = received_length.div_ceil(tcp::MSS_BYTES) as u64;
        if received_segments > observed_segments {
            deadline = deadline
                .saturating_add(
                    (received_segments - observed_segments)
                        .saturating_mul(tcp::TCP_MAX_RETRY_LIFETIME_TICKS),
                )
                .min(hard_deadline);
            observed_segments = received_segments;
        }
        let new_peer_activity = peer_activity_generation.wrapping_sub(observed_peer_activity);
        if new_peer_activity != 0 {
            deadline = deadline
                .saturating_add(
                    u64::from(new_peer_activity).saturating_mul(tcp::TCP_MAX_RETRY_LIFETIME_TICKS),
                )
                .min(hard_deadline);
            observed_peer_activity = peer_activity_generation;
        }
        tcp_poll_step()?;
    }
}

#[unsafe(link_section = ".northstar.hot.tcp_wait")]
fn tcp_wait_for_receive_bytes(minimum: usize) -> Result<(), TcpFailure> {
    if minimum == 0 {
        return Ok(());
    }
    let started_ticks = tcp_current_ticks()?;
    let max_segments = tcp::MAX_STREAM_BYTES.div_ceil(tcp::MSS_BYTES) as u64;
    let hard_deadline = started_ticks
        .saturating_add(tcp::TCP_MAX_RETRY_LIFETIME_TICKS.saturating_mul(max_segments + 1));
    let mut deadline = started_ticks
        .saturating_add(TCP_PERSIST_WAIT_TICKS)
        .min(hard_deadline);
    let mut observed_segments = 0u64;
    let mut observed_peer_activity =
        unsafe { (*addr_of!(TCP_CONNECTION)).peer_activity_generation };

    loop {
        let (failure, peer_fin, received_length, peer_activity_generation) = unsafe {
            let connection = &*addr_of!(TCP_CONNECTION);
            (
                connection.failure,
                connection.peer_fin,
                connection.received_length,
                connection.peer_activity_generation,
            )
        };
        if let Some(failure) = failure {
            return Err(failure);
        }
        if received_length >= minimum || peer_fin {
            return Ok(());
        }
        let now_ticks = tcp_current_ticks()?;
        if now_ticks >= deadline {
            return Err(TcpFailure::Timeout);
        }

        let received_segments = received_length.div_ceil(tcp::MSS_BYTES) as u64;
        if received_segments > observed_segments {
            deadline = deadline
                .saturating_add(
                    (received_segments - observed_segments)
                        .saturating_mul(tcp::TCP_MAX_RETRY_LIFETIME_TICKS),
                )
                .min(hard_deadline);
            observed_segments = received_segments;
        }
        let new_peer_activity = peer_activity_generation.wrapping_sub(observed_peer_activity);
        if new_peer_activity != 0 {
            deadline = deadline
                .saturating_add(
                    u64::from(new_peer_activity).saturating_mul(tcp::TCP_MAX_RETRY_LIFETIME_TICKS),
                )
                .min(hard_deadline);
            observed_peer_activity = peer_activity_generation;
        }
        tcp_poll_step()?;
    }
}

#[unsafe(link_section = ".northstar.hot.tcp_step")]
fn tcp_poll_step() -> Result<(), TcpFailure> {
    let now_ticks = tcp_current_ticks()?;
    let retry = unsafe {
        let connection = &mut *addr_of_mut!(TCP_CONNECTION);
        connection.polls = connection.polls.wrapping_add(1);
        if let Some(failure) = connection.failure {
            return Err(failure);
        }
        let oldest_segment = connection.send_window.segment(0);
        let oldest_data = oldest_segment.is_some_and(|segment| segment.length != 0);
        let persist_probe_outstanding = oldest_segment.is_some_and(|segment| {
            segment.length != 0 && connection.persist_probe_sequence == Some(segment.sequence)
        });
        if connection.peer_window == 0 && connection.pending && oldest_data {
            let initial_interval = connection.retransmission_timer.rto_ticks();
            connection.persist_timer.arm(now_ticks, initial_interval);
        } else if connection.peer_window != 0 && connection.persist_timer.is_armed() {
            connection.persist_timer.reset();
            if connection.pending {
                connection.retransmission_timer.restart(now_ticks);
                connection.retries = 0;
            }
        }
        if connection.peer_window == 0
            && connection.pending
            && oldest_data
            && persist_probe_outstanding
            && connection.persist_timer.probe_due(now_ticks)
        {
            let interval = connection.persist_timer.interval_ticks() as u32;
            connection.persist_timer.record_probe(now_ticks);
            let segment = connection.send_window.segment(0).unwrap();
            Some((true, 0, segment.flags, segment.sequence, interval, 0))
        } else if connection.pending
            && !persist_probe_outstanding
            && connection.retransmission_timer.is_due(now_ticks)
        {
            if connection.retries >= tcp::MAX_RETRANSMISSIONS {
                connection.failure = Some(TcpFailure::Timeout);
                return Err(TcpFailure::Timeout);
            }
            connection.retries += 1;
            let interval = connection.retransmission_timer.rto_ticks() as u32;
            connection.retransmission_timer.on_timeout(now_ticks);
            let flags = connection
                .send_window
                .segment(0)
                .map_or(0, |segment| segment.flags);
            let sequence = connection
                .send_window
                .segment(0)
                .map_or(connection.send_unacknowledged, |segment| segment.sequence);
            let flight_size = connection.send_window.data_bytes_in_flight();
            if flight_size != 0 {
                connection.congestion.retransmission_timeout(flight_size);
                connection.fast_retransmit.record_timeout(
                    connection.send_unacknowledged,
                    connection.peer_window,
                    connection.send_next,
                );
            }
            Some((
                false,
                connection.retries,
                flags,
                sequence,
                interval,
                flight_size,
            ))
        } else {
            None
        }
    };
    if let Some((persist, retries, flags, sequence, interval, flight_size)) = retry {
        if persist {
            crate::serial_write(b"NORTHSTAR_NET_TCP_PERSIST_PROBE side=client seq=");
            crate::serial_write_u32(sequence);
            crate::serial_write(b" interval_ticks=");
            crate::serial_write_u32(interval as u32);
            crate::serial_write(b"\r\n");
            tcp_send_window_probe(0)?;
        } else {
            crate::serial_write(b"NORTHSTAR_NET_TCP_RETRANSMIT retry=");
            crate::serial_write_u32(retries as u32);
            crate::serial_write(b" flags=");
            crate::serial_write_u32(flags as u32);
            crate::serial_write(b" interval_ticks=");
            crate::serial_write_u32(interval as u32);
            crate::serial_write(b" next_rto_ticks=");
            crate::serial_write_u32(unsafe {
                (*addr_of!(TCP_CONNECTION)).retransmission_timer.rto_ticks() as u32
            });
            crate::serial_write(b"\r\n");
            if flight_size != 0 {
                let connection = unsafe { &*addr_of!(TCP_CONNECTION) };
                tcp_report_congestion(b"client", None, b"rto", connection, flight_size);
            }
            tcp_send_window_segment(0)?;
        }
    }
    // Drain a bounded batch while briefly allowing timer/NIC IRQs through.
    // Sleeping here can leave a burst queued long enough to overflow the NIC
    // ring; the short IRQ windows still let TCP deadlines advance.
    for _ in 0..32 {
        unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
        let result = poll_once();
        unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
        match result {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(error) => {
                report_tcp_io_error(error);
                unsafe { (*addr_of_mut!(TCP_CONNECTION)).failure = Some(TcpFailure::Io) };
                return Err(TcpFailure::Io);
            }
        }
    }
    Ok(())
}

fn tcp_service_frame(frame_length: usize) {
    let receive = unsafe { &*addr_of!(RECEIVE_BUFFER) };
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
    let segment = match tcp::parse_segment(ipv4.source, ipv4.destination, ipv4.payload) {
        Ok(segment) => segment,
        Err(tcp::Error::InvalidChecksum) => {
            if tcp_server::is_active() {
                tcp_server::service_frame(frame_length);
            } else {
                crate::serial_write(b"NORTHSTAR_NET_TCP_DROP reason=checksum\r\n");
            }
            return;
        }
        Err(_) => {
            if tcp_server::is_active() {
                tcp_server::service_frame(frame_length);
            } else {
                crate::serial_write(b"NORTHSTAR_NET_TCP_DROP reason=malformed_segment\r\n");
            }
            return;
        }
    };
    let route = unsafe {
        let active = &*addr_of!(TCP_CONNECTION);
        if active.state != TcpState::Closed
            && active.local_ip == ipv4.destination
            && active.remote_ip == ipv4.source
            && active.local_port == segment.destination_port
            && active.remote_port == segment.source_port
        {
            Some((None, active.next_hop))
        } else {
            let slots = &*addr_of!(USER_TCP_SOCKETS);
            let found = slots.iter().position(|slot| {
                slot.in_use
                    && slot.connection.state != TcpState::Closed
                    && slot.connection.local_ip == ipv4.destination
                    && slot.connection.remote_ip == ipv4.source
                    && slot.connection.local_port == segment.destination_port
                    && slot.connection.remote_port == segment.source_port
            });
            found.map(|index| (Some(index), slots[index].connection.next_hop))
        }
    };
    let Some((user_slot, next_hop)) = route else {
        if tcp_time_wait_handle_segment(ipv4.source, ipv4.destination, segment, ethernet.source) {
            return;
        }
        tcp_server::service_frame(frame_length);
        return;
    };
    let expected_mac = unsafe { network_stack_mut().arp_lookup(next_hop) };
    if expected_mac != Some(ethernet.source) {
        crate::serial_write(b"NORTHSTAR_NET_TCP_DROP reason=neighbor_mac\r\n");
        return;
    }
    if let Some(index) = user_slot {
        let (saved, previous_user_slot) = unsafe {
            let saved = addr_of!(TCP_CONNECTION).read();
            let previous_user_slot = addr_of!(TCP_ACTIVE_USER_SLOT).read();
            addr_of_mut!(TCP_ACTIVE_USER_SLOT).write(Some(index));
            (saved, previous_user_slot)
        };
        unsafe {
            addr_of_mut!(TCP_CONNECTION).write(
                (&*addr_of!(USER_TCP_SOCKETS)
                    .cast::<UserTcpSocket>()
                    .add(index))
                    .connection,
            );
        }
        tcp_handle_segment(segment);
        unsafe {
            let slot = &mut *addr_of_mut!(USER_TCP_SOCKETS)
                .cast::<UserTcpSocket>()
                .add(index);
            slot.connection = addr_of!(TCP_CONNECTION).read();
            addr_of_mut!(TCP_CONNECTION).write(saved);
            addr_of_mut!(TCP_ACTIVE_USER_SLOT).write(previous_user_slot);
        }
    } else {
        tcp_handle_segment(segment);
        unsafe {
            let connection = addr_of!(TCP_CONNECTION).read();
            let slots = &mut *addr_of_mut!(USER_TCP_SOCKETS);
            if let Some(slot) = slots.iter_mut().find(|slot| {
                slot.in_use
                    && slot.connection.local_ip == ipv4.destination
                    && slot.connection.remote_ip == ipv4.source
                    && slot.connection.local_port == segment.destination_port
                    && slot.connection.remote_port == segment.source_port
            }) {
                slot.connection = connection;
            }
        }
    }
}

fn tcp_sequence_drop_reason(sequence: u32, expected: u32) -> &'static [u8] {
    let distance = sequence.wrapping_sub(expected);
    if distance == 0 {
        b"sequence"
    } else if distance & 0x8000_0000 != 0 {
        b"duplicate_data"
    } else {
        b"out_of_order"
    }
}

/// Accept duplicate, partial, and cumulative ACKs only within the transmitted
/// sequence range, using TCP serial-number arithmetic across wraparound.
fn tcp_ack_is_valid(connection: &TcpControlBlock, acknowledgement: u32) -> bool {
    tcp::SendWindow::acknowledgement_advance(
        acknowledgement,
        connection.send_unacknowledged,
        connection.send_next,
    )
    .is_some()
}

fn tcp_update_peer_window(
    connection: &mut TcpControlBlock,
    sequence: u32,
    acknowledgement: u32,
    window: u16,
    now_ticks: u64,
) -> bool {
    if !connection
        .peer_window_update
        .accept(sequence, acknowledgement)
    {
        return false;
    }
    connection.peer_window = window;
    if window != 0 {
        connection.persist_probe_sequence = None;
    }
    if window != 0 && connection.persist_timer.is_armed() {
        connection.persist_timer.reset();
        if connection.pending {
            connection.retransmission_timer.restart(now_ticks);
            connection.retries = 0;
        }
    }
    true
}

fn tcp_apply_ack(
    connection: &mut TcpControlBlock,
    acknowledgement: u32,
    now_ticks: u64,
) -> Result<tcp::SendAck, TcpFailure> {
    if let Some(sample_ticks) = connection.send_window.rtt_sample_ticks(
        acknowledgement,
        connection.send_unacknowledged,
        connection.send_next,
        now_ticks,
    ) {
        connection.retransmission_timer.sample(sample_ticks);
        crate::serial_write(b"NORTHSTAR_NET_TCP_RTT_SAMPLE side=");
        crate::serial_write(if connection.server_side {
            b"server"
        } else {
            b"client"
        });
        crate::serial_write(b" local_port=");
        crate::serial_write_u32(connection.local_port as u32);
        crate::serial_write(b" remote_port=");
        crate::serial_write_u32(connection.remote_port as u32);
        crate::serial_write(b" ack=");
        crate::serial_write_u32(acknowledgement);
        crate::serial_write(b" sample_ticks=");
        crate::serial_write_u32(sample_ticks as u32);
        crate::serial_write(b" rto_ticks=");
        crate::serial_write_u32(connection.retransmission_timer.rto_ticks() as u32);
        crate::serial_write(b"\r\n");
    }
    let acknowledged = connection
        .send_window
        .acknowledge(
            acknowledgement,
            connection.send_unacknowledged,
            connection.send_next,
        )
        .map_err(|_| TcpFailure::Protocol)?;
    if acknowledged.advanced != 0 {
        connection.send_unacknowledged = acknowledgement;
        connection.persist_probe_sequence = None;
        connection.pending = !connection.send_window.is_empty();
        connection
            .retransmission_timer
            .on_ack_progress(now_ticks, connection.pending);
        connection.retries = 0;
    }
    Ok(acknowledged)
}

fn tcp_segment_sequence_acceptable(connection: &TcpControlBlock, segment: TcpSegment<'_>) -> bool {
    let sequence_length = segment.payload.len() + usize::from(segment.flags & tcp::FIN != 0);
    tcp::sequence_segment_in_receive_window(
        segment.sequence,
        sequence_length,
        connection.receive_next,
        tcp_receive_window(connection),
    ) || (segment.payload.is_empty()
        && segment.flags & tcp::FIN != 0
        && segment.sequence == connection.receive_next)
}

fn tcp_reassemble_connection(
    connection: &mut TcpControlBlock,
    active_user_slot: Option<usize>,
    segment: TcpSegment<'_>,
    capacity: usize,
) -> Result<tcp::ReassemblyOutcome, tcp::ReassemblyError> {
    if let Some(index) = active_user_slot {
        let socket = user_tcp_socket_mut(index);
        let outcome = connection.receive_reassembly.process(
            segment.sequence,
            segment.payload,
            segment.flags,
            &mut socket.received_payload,
            capacity,
            &mut connection.receive_next,
            &mut connection.received_length,
            &mut connection.peer_fin,
            &mut connection.message_ready,
        )?;
        socket.received_total = socket
            .received_total
            .saturating_add(outcome.inserted_bytes)
            .saturating_sub(outcome.discarded_after_fin_bytes);
        Ok(outcome)
    } else {
        connection.receive_reassembly.process(
            segment.sequence,
            segment.payload,
            segment.flags,
            &mut connection.received_payload,
            capacity,
            &mut connection.receive_next,
            &mut connection.received_length,
            &mut connection.peer_fin,
            &mut connection.message_ready,
        )
    }
}

pub(super) fn tcp_report_reassembly(outcome: tcp::ReassemblyOutcome) {
    if outcome.buffered_out_of_order {
        crate::serial_write(b"NORTHSTAR_NET_TCP_REASSEMBLY action=buffered bytes=");
        crate::serial_write_u32(outcome.inserted_bytes as u32);
        crate::serial_write(b"\r\n");
    }
    if outcome.duplicate_bytes != 0 || outcome.conflicting_bytes != 0 {
        crate::serial_write(b"NORTHSTAR_NET_TCP_REASSEMBLY action=overlap duplicate=");
        crate::serial_write_u32(outcome.duplicate_bytes as u32);
        crate::serial_write(b" conflicting=");
        crate::serial_write_u32(outcome.conflicting_bytes as u32);
        crate::serial_write(b"\r\n");
    }
    if outcome.fin_queued && !outcome.fin_consumed {
        crate::serial_write(b"NORTHSTAR_NET_TCP_REASSEMBLY action=fin_deferred\r\n");
    }
    if outcome.fin_consumed {
        crate::serial_write(b"NORTHSTAR_NET_TCP_REASSEMBLY action=fin_consumed\r\n");
    }
}

fn tcp_handle_segment(segment: TcpSegment<'_>) {
    let mut send_ack = false;
    let mut retransmit_fast = false;
    let mut retransmit_partial_ack = false;
    let mut syn_timeout_reset = false;
    let mut congestion_event: Option<(&'static [u8], usize)> = None;
    let mut drop_reason: Option<&'static [u8]> = None;
    let now_ticks = monotonic_ticks().unwrap_or(0);
    unsafe {
        let connection = &mut *addr_of_mut!(TCP_CONNECTION);
        if connection.state == TcpState::SynSent {
            if segment.flags & tcp::RST != 0 {
                if segment.flags & tcp::ACK != 0 && segment.acknowledgement == connection.send_next
                {
                    connection.failure = Some(TcpFailure::Refused);
                }
                return;
            }
            if segment.flags & (tcp::SYN | tcp::ACK | tcp::FIN) == (tcp::SYN | tcp::ACK)
                && segment.acknowledgement == connection.send_next
                && segment.payload.is_empty()
            {
                let had_syn_timeout = connection.retries != 0;
                connection.send_unacknowledged = segment.acknowledgement;
                connection.send_window.clear();
                connection.pending = false;
                connection.retransmission_timer.stop();
                if had_syn_timeout {
                    connection.retransmission_timer.reset_after_syn_timeout();
                    syn_timeout_reset = true;
                }
                connection.retries = 0;
                connection.receive_next = segment.sequence.wrapping_add(1);
                connection.receive_reassembly.begin(connection.receive_next);
                tcp_update_peer_window(
                    connection,
                    segment.sequence,
                    segment.acknowledgement,
                    segment.window,
                    now_ticks,
                );
                connection
                    .fast_retransmit
                    .reset_baseline(segment.acknowledgement, segment.window);
                connection.state = TcpState::Established;
                congestion_event = Some((b"init", 0));
                send_ack = true;
            } else {
                drop_reason = Some(b"handshake");
            }
        } else if connection.state == TcpState::Closed {
            return;
        } else if segment.flags & tcp::RST != 0 {
            if segment.sequence == connection.receive_next {
                connection.failure = Some(TcpFailure::Reset);
            } else {
                drop_reason = Some(b"sequence");
            }
        } else if segment.flags & (tcp::URG | 0xc0) != 0 {
            send_ack = true;
            drop_reason = Some(b"unsupported_flags");
        } else if segment.flags & tcp::SYN != 0 {
            if segment.flags & tcp::ACK != 0
                && segment.sequence.wrapping_add(1) == connection.receive_next
                && segment.acknowledgement == connection.initial_sequence.wrapping_add(1)
            {
                send_ack = true;
            } else {
                drop_reason = Some(b"sequence");
            }
        } else if segment.flags & tcp::ACK == 0
            || !tcp_segment_sequence_acceptable(connection, segment)
        {
            if (!segment.payload.is_empty() || segment.flags & tcp::FIN != 0)
                && segment.flags & tcp::ACK != 0
                && tcp_ack_is_valid(connection, segment.acknowledgement)
            {
                connection.peer_activity_generation =
                    connection.peer_activity_generation.wrapping_add(1);
            }
            send_ack = true;
            drop_reason = Some(if segment.flags & tcp::ACK == 0 {
                b"ack_flag"
            } else {
                tcp_sequence_drop_reason(segment.sequence, connection.receive_next)
            });
        } else if !tcp_ack_is_valid(connection, segment.acknowledgement) {
            send_ack = true;
            drop_reason = Some(b"acknowledgement");
        } else {
            if !segment.payload.is_empty() || segment.flags & tcp::FIN != 0 {
                connection.peer_activity_generation =
                    connection.peer_activity_generation.wrapping_add(1);
            }
            tcp_update_peer_window(
                connection,
                segment.sequence,
                segment.acknowledgement,
                segment.window,
                now_ticks,
            );
            let oldest_segment_has_data = connection
                .send_window
                .segment(0)
                .map_or(false, |window_segment| window_segment.length != 0);
            let in_recovery = connection.fast_retransmit.in_recovery();
            let duplicate_ack_in_recovery =
                connection.fast_retransmit.is_duplicate_ack_in_recovery(
                    segment.acknowledgement,
                    connection.send_unacknowledged,
                    connection.send_next,
                    segment.flags,
                    segment.payload.len(),
                    connection.peer_window,
                    oldest_segment_has_data,
                );
            let acknowledged_data_bytes = connection
                .send_window
                .acknowledged_data_bytes(
                    segment.acknowledgement,
                    connection.send_unacknowledged,
                    connection.send_next,
                )
                .unwrap_or(0);
            let acknowledgement_advanced =
                segment.acknowledgement != connection.send_unacknowledged;
            if duplicate_ack_in_recovery {
                connection.congestion.acknowledge_duplicate_in_recovery();
                congestion_event = Some((b"duplicate_ack", 0));
            }
            if connection.fast_retransmit.observe_ack(
                segment.acknowledgement,
                connection.send_unacknowledged,
                connection.send_next,
                segment.flags,
                segment.payload.len(),
                connection.peer_window,
                oldest_segment_has_data,
            ) {
                if in_recovery {
                    retransmit_partial_ack = true;
                } else {
                    retransmit_fast = true;
                    let flight_size = connection.send_window.data_bytes_in_flight();
                    connection.congestion.enter_fast_recovery(flight_size);
                    congestion_event = Some((b"fast_retransmit", flight_size));
                }
            }
            let acknowledged = match tcp_apply_ack(connection, segment.acknowledgement, now_ticks) {
                Ok(acknowledged) => Some(acknowledged),
                Err(_) => {
                    connection.failure = Some(TcpFailure::Protocol);
                    drop_reason = Some(b"acknowledgement_state");
                    send_ack = true;
                    None
                }
            };
            if let Some(acknowledged) = acknowledged {
                if acknowledgement_advanced {
                    if in_recovery {
                        if connection.fast_retransmit.in_recovery() {
                            connection
                                .congestion
                                .acknowledge_partial_recovery(acknowledged_data_bytes);
                            congestion_event =
                                Some((b"partial_ack", acknowledged_data_bytes as usize));
                        } else {
                            let flight_size = connection.send_window.data_bytes_in_flight();
                            connection.congestion.complete_recovery(flight_size);
                            congestion_event = Some((b"recovery_complete", flight_size));
                        }
                    } else if connection
                        .congestion
                        .acknowledge_new_data(acknowledged_data_bytes)
                    {
                        congestion_event = Some((b"ack_growth", acknowledged_data_bytes as usize));
                    }
                }
                let acknowledged_flags = acknowledged.acknowledged_flags;
                if acknowledged_flags & tcp::FIN != 0 {
                    connection.state = match connection.state {
                        TcpState::FinWait1 if connection.peer_fin => TcpState::TimeWait,
                        TcpState::FinWait1 => TcpState::FinWait2,
                        TcpState::Closing => TcpState::TimeWait,
                        TcpState::LastAck => TcpState::Closed,
                        state => state,
                    };
                }
                if connection.peer_fin
                    && (!segment.payload.is_empty() || segment.flags & tcp::FIN != 0)
                {
                    drop_reason = Some(b"after_fin");
                    send_ack = true;
                } else if !segment.payload.is_empty() || segment.flags & tcp::FIN != 0 {
                    let active_user_slot = addr_of!(TCP_ACTIVE_USER_SLOT).read();
                    let capacity = if active_user_slot.is_some() {
                        tcp::MAX_STREAM_BYTES
                    } else {
                        tcp::MAX_SHELL_STREAM_BYTES
                    };
                    match tcp_reassemble_connection(connection, active_user_slot, segment, capacity)
                    {
                        Ok(outcome) => {
                            tcp_report_reassembly(outcome);
                            if outcome.fin_consumed {
                                connection.state = match connection.state {
                                    TcpState::Established => TcpState::CloseWait,
                                    TcpState::FinWait1 => TcpState::Closing,
                                    TcpState::FinWait2 | TcpState::Closing => TcpState::TimeWait,
                                    TcpState::LastAck | TcpState::CloseWait => connection.state,
                                    state => state,
                                };
                            }
                            send_ack = true;
                        }
                        Err(_) => {
                            drop_reason = Some(b"reassembly_state");
                            connection.failure = Some(TcpFailure::Protocol);
                            send_ack = true;
                        }
                    }
                }
            }
        }
    }
    if syn_timeout_reset {
        crate::serial_write(b"NORTHSTAR_NET_TCP_RTO_RESET reason=syn_timeout ticks=");
        crate::serial_write_u32(unsafe {
            (*addr_of!(TCP_CONNECTION)).retransmission_timer.rto_ticks() as u32
        });
        crate::serial_write(b"\r\n");
    }
    if let Some(reason) = drop_reason {
        crate::serial_write(b"NORTHSTAR_NET_TCP_DROP reason=");
        crate::serial_write(reason);
        crate::serial_write(b"\r\n");
    }
    if let Some((event, bytes)) = congestion_event {
        let connection = unsafe { &*addr_of!(TCP_CONNECTION) };
        tcp_report_congestion(b"client", None, event, connection, bytes);
    }
    if retransmit_fast {
        crate::serial_write(b"NORTHSTAR_NET_TCP_FAST_RETRANSMIT segment=oldest_unacknowledged\r\n");
        if let Err(failure) = tcp_send_window_segment(0) {
            unsafe { (*addr_of_mut!(TCP_CONNECTION)).failure = Some(failure) };
        }
    }
    if retransmit_partial_ack {
        crate::serial_write(
            b"NORTHSTAR_NET_TCP_FAST_RECOVERY partial_ack=1 segment=oldest_unacknowledged\r\n",
        );
        if let Err(failure) = tcp_send_window_segment(0) {
            unsafe { (*addr_of_mut!(TCP_CONNECTION)).failure = Some(failure) };
        }
    }
    if send_ack {
        if let Err(failure) = tcp_send_ack() {
            unsafe { (*addr_of_mut!(TCP_CONNECTION)).failure = Some(failure) };
        }
    }
}

fn tcp_fail(failure: TcpFailure, phase: &[u8]) -> i64 {
    crate::serial_write(b"NORTHSTAR_NET_TCP_FAILURE phase=");
    crate::serial_write(phase);
    crate::serial_write(b" reason=");
    match failure {
        TcpFailure::Refused => crate::serial_write(b"refused"),
        TcpFailure::Reset => crate::serial_write(b"reset"),
        TcpFailure::Timeout => crate::serial_write(b"timeout"),
        TcpFailure::Protocol => crate::serial_write(b"protocol"),
        TcpFailure::Io => crate::serial_write(b"io"),
    }
    let (retries, polls) = unsafe {
        let connection = &*addr_of!(TCP_CONNECTION);
        (connection.retries, connection.polls)
    };
    crate::serial_write(b" retries=");
    crate::serial_write_u32(retries as u32);
    crate::serial_write(b" polls=");
    crate::serial_write_u32(polls);
    crate::serial_write(b"\r\n");
    unsafe { addr_of_mut!(TCP_CONNECTION).write(TcpControlBlock::new()) };
    match failure {
        TcpFailure::Refused => ERROR_CONNECTION_REFUSED,
        TcpFailure::Reset => ERROR_CONNECTION_RESET,
        TcpFailure::Timeout => ERROR_TIMEOUT,
        TcpFailure::Protocol => ERROR_DNS_PROTOCOL,
        TcpFailure::Io => ERROR_IO,
    }
}

fn tcp_failure_to_errno(failure: TcpFailure) -> i64 {
    match failure {
        TcpFailure::Refused => ERROR_CONNECTION_REFUSED,
        TcpFailure::Reset => ERROR_CONNECTION_RESET,
        TcpFailure::Timeout => ERROR_TIMEOUT,
        TcpFailure::Protocol => ERROR_DNS_PROTOCOL,
        TcpFailure::Io => ERROR_IO,
    }
}

/// Acquire and install one bounded DHCPv4 lease. All packets and protocol state stay in CPL0.
pub fn dhcp() -> i64 {
    service_dhcp_lifecycle();
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        crate::serial_write(b"NORTHSTAR_NET_DHCP_NO_DEVICE\r\n");
        return ERROR_NO_DEVICE;
    }
    if matches!(
        unsafe { addr_of!(DHCP_LIFECYCLE).read().state() },
        dhcp_lifecycle::State::Bound
            | dhcp_lifecycle::State::Renewing
            | dhcp_lifecycle::State::Rebinding
    ) {
        crate::serial_write(b"NORTHSTAR_NET_DHCP_ALREADY_BOUND action=keep_existing_lease\r\n");
        return 0;
    }
    let Some(acquired_clock_ticks) = monotonic_ticks() else {
        crate::serial_write(b"NORTHSTAR_NET_DHCP_CLOCK_UNAVAILABLE action=reject_lease\r\n");
        return ERROR_IO;
    };
    let mac = unsafe { network_stack_mut().local_mac() };
    let transaction_id = next_dhcp_transaction_id(mac);
    crate::serial_write(b"NORTHSTAR_NET_DHCP_START xid=");
    crate::serial_write_u32(transaction_id);
    crate::serial_write(b" retries=");
    crate::serial_write_u32(DHCP_MAX_RETRIES as u32);
    crate::serial_write(b" polls_per_phase=");
    crate::serial_write_u32(DHCP_POLL_LIMIT as u32);
    crate::serial_write(b"\r\n");

    let mut payload = [0u8; dhcp::DHCP_PACKET_BYTES];
    let mut offered: Option<(dhcp::Reply, [u8; 4])> = None;
    for attempt in 1..=DHCP_MAX_RETRIES {
        if dhcp::build_discover(&mut payload, transaction_id, mac).is_err() {
            return ERROR_DHCP_PROTOCOL;
        }
        if let Err(error) = send_dhcp_packet(&payload) {
            report_udp_io_error(error);
            return ERROR_IO;
        }
        crate::serial_write(b"NORTHSTAR_NET_DHCP_DISCOVER attempt=");
        crate::serial_write_u32(attempt as u32);
        crate::serial_write(b"\r\n");
        for _ in 0..DHCP_POLL_LIMIT {
            match poll_once() {
                Ok(Some((length, FrameKind::DhcpDatagram))) => {
                    match read_dhcp_reply(length, transaction_id, mac) {
                        Ok((reply, source_ip)) if reply.message_type == MessageType::Offer => {
                            if source_ip != reply.server_identifier.unwrap_or([0; 4]) {
                                report_dhcp_ignore(b"offer_server_identity_mismatch");
                                continue;
                            }
                            match validate_lease(&reply) {
                                Ok(_) => {
                                    crate::serial_write(b"NORTHSTAR_NET_DHCP_OFFER address=");
                                    write_ipv4(reply.offered_address);
                                    crate::serial_write(b" server=");
                                    write_ipv4(reply.server_identifier.unwrap());
                                    crate::serial_write(b"\r\n");
                                    offered = Some((reply, source_ip));
                                    break;
                                }
                                Err(reason) => report_dhcp_ignore(reason),
                            }
                        }
                        Ok((_, _)) => report_dhcp_ignore(b"unexpected_message_type"),
                        Err(error) => report_dhcp_ignore(error.name()),
                    }
                }
                Ok(Some(_)) | Ok(None) => {}
                Err(error) => {
                    report_udp_io_error(error);
                    return ERROR_IO;
                }
            }
            core::hint::spin_loop();
        }
        if offered.is_some() {
            break;
        }
    }
    let Some((offer, offer_source)) = offered else {
        crate::serial_write(b"NORTHSTAR_NET_DHCP_TIMEOUT phase=offer retries=");
        crate::serial_write_u32(DHCP_MAX_RETRIES as u32);
        crate::serial_write(b"\r\n");
        return ERROR_TIMEOUT;
    };
    let server_identifier = offer.server_identifier.unwrap();
    let requested_address = offer.offered_address;
    let mut acknowledged: Option<dhcp::Reply> = None;
    for attempt in 1..=DHCP_MAX_RETRIES {
        if dhcp::build_request(
            &mut payload,
            transaction_id,
            mac,
            requested_address,
            server_identifier,
        )
        .is_err()
        {
            return ERROR_DHCP_PROTOCOL;
        }
        if let Err(error) = send_dhcp_packet(&payload) {
            report_udp_io_error(error);
            return ERROR_IO;
        }
        crate::serial_write(b"NORTHSTAR_NET_DHCP_REQUEST attempt=");
        crate::serial_write_u32(attempt as u32);
        crate::serial_write(b"\r\n");
        for _ in 0..DHCP_POLL_LIMIT {
            match poll_once() {
                Ok(Some((length, FrameKind::DhcpDatagram))) => {
                    match read_dhcp_reply(length, transaction_id, mac) {
                        Ok((reply, source_ip))
                            if reply.server_identifier == Some(server_identifier)
                                && source_ip == server_identifier =>
                        {
                            match reply.message_type {
                                MessageType::Nak => {
                                    crate::serial_write(b"NORTHSTAR_NET_DHCP_NAK server=");
                                    write_ipv4(server_identifier);
                                    crate::serial_write(b"\r\n");
                                    return ERROR_DHCP_REJECTED;
                                }
                                MessageType::Ack => {
                                    if reply.offered_address != requested_address {
                                        report_dhcp_ignore(b"ack_address_mismatch");
                                        continue;
                                    }
                                    match validate_lease(&reply) {
                                        Ok(lease) => {
                                            acknowledged = Some(reply);
                                            // Preserve the validated ACK configuration until the
                                            // commit below; the helper re-validates it there.
                                            let _ = lease;
                                            break;
                                        }
                                        Err(reason) => report_dhcp_ignore(reason),
                                    }
                                }
                                MessageType::Offer => {
                                    report_dhcp_ignore(b"unexpected_offer_during_request")
                                }
                            }
                        }
                        Ok(_) => report_dhcp_ignore(b"request_server_identity_mismatch"),
                        Err(error) => report_dhcp_ignore(error.name()),
                    }
                }
                Ok(Some(_)) | Ok(None) => {}
                Err(error) => {
                    report_udp_io_error(error);
                    return ERROR_IO;
                }
            }
            core::hint::spin_loop();
        }
        if acknowledged.is_some() {
            break;
        }
    }
    let Some(ack) = acknowledged else {
        crate::serial_write(b"NORTHSTAR_NET_DHCP_TIMEOUT phase=ack retries=");
        crate::serial_write_u32(DHCP_MAX_RETRIES as u32);
        crate::serial_write(b"\r\n");
        return ERROR_TIMEOUT;
    };
    if offer_source != server_identifier {
        report_dhcp_ignore(b"selected_server_identity_mismatch");
        return ERROR_DHCP_PROTOCOL;
    }
    let lease = match validate_lease(&ack) {
        Ok(lease) => lease,
        Err(reason) => {
            report_dhcp_ignore(reason);
            return ERROR_DHCP_ADDRESS;
        }
    };
    let now_ticks = monotonic_ticks().unwrap_or(acquired_clock_ticks);
    if !install_dhcp_lease(lease, now_ticks) {
        crate::serial_write(b"NORTHSTAR_NET_DHCP_CLOCK_UNAVAILABLE action=reject_lease\r\n");
        return ERROR_IO;
    }
    crate::serial_write(b"NORTHSTAR_NET_DHCP_ACK address=");
    write_ipv4(lease.address);
    crate::serial_write(b" netmask=");
    write_ipv4(lease.netmask);
    crate::serial_write(b" broadcast=");
    write_ipv4(lease.broadcast);
    crate::serial_write(b" gateway=");
    write_ipv4(lease.gateway.unwrap_or([0; 4]));
    crate::serial_write(b" dns=");
    write_ipv4(lease.dns_server.unwrap_or([0; 4]));
    crate::serial_write(b" lease_seconds=");
    crate::serial_write_u32(lease.lease_seconds);
    if lease.gateway.is_some() {
        crate::serial_write(b" routing=default_via_gateway\r\n");
    } else {
        crate::serial_write(b" routing=no_default_gateway\r\n");
    }

    crate::console_write(b"DHCP lease acquired: address ");
    console_write_ipv4(lease.address);
    crate::console_write(b" mask ");
    console_write_ipv4(lease.netmask);
    crate::console_write(b" broadcast ");
    console_write_ipv4(lease.broadcast);
    crate::console_write(b" gateway ");
    console_write_ipv4(lease.gateway.unwrap_or([0; 4]));
    crate::console_write(b" DNS ");
    console_write_ipv4(lease.dns_server.unwrap_or([0; 4]));
    crate::console_write(b" lease ");
    console_write_u32(lease.lease_seconds);
    if lease.gateway.is_some() {
        crate::console_write(b"s (default route installed)\r\n");
    } else {
        crate::console_write(b"s (no default route)\r\n");
    }
    0
}

/// Resolve one hostname to a direct A record using the DNS server from the active lease.
/// Queries are bounded and remain entirely in supervisor-owned network buffers.
pub fn resolve_a(index: usize, address: u64) -> i64 {
    let mut hostname = [0u8; dns::MAX_DNS_NAME_BYTES + 1];
    let name_length = match read_user_text(index, address, &mut hostname) {
        Ok(length) => length,
        Err(error) => return error,
    };
    let name = &hostname[..name_length];
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        crate::serial_write(b"NORTHSTAR_NET_DNS_NO_DEVICE\r\n");
        return ERROR_NO_DEVICE;
    }
    let Some(server) = (unsafe { addr_of!(DNS_SERVER).read() }) else {
        crate::serial_write(b"NORTHSTAR_NET_DNS_NO_SERVER reason=no_dhcp_dns_option\r\n");
        return ERROR_DNS_NO_SERVER;
    };
    let next_hop = match unsafe { network_stack_mut().route_next_hop(server) } {
        Ok(next_hop) => next_hop,
        Err(_) => {
            crate::serial_write(b"NORTHSTAR_NET_DNS_UNREACHABLE server=");
            write_ipv4(server);
            crate::serial_write(b" reason=no_route\r\n");
            return ERROR_NETWORK_UNREACHABLE;
        }
    };
    let local_ip = unsafe { network_stack_mut().local_ip() };
    let mac = unsafe { network_stack_mut().local_mac() };
    let transaction_id = unsafe {
        let sequence = addr_of!(DNS_SEQUENCE).read().wrapping_add(1);
        addr_of_mut!(DNS_SEQUENCE).write(sequence);
        u16::from_be_bytes([mac[4], mac[5]]) ^ sequence as u16 ^ 0x4e53
    };
    let mut query = [0u8; dns::MAX_DNS_PACKET_BYTES];
    let query_length = match dns::build_query(&mut query, transaction_id, name) {
        Ok(length) => length,
        Err(dns::Error::InvalidName) => return ERROR_INVALID_ARGUMENT,
        Err(_) => return ERROR_DNS_PROTOCOL,
    };
    crate::serial_write(b"NORTHSTAR_NET_DNS_START name=");
    crate::serial_write(name);
    crate::serial_write(b" server=");
    write_ipv4(server);
    crate::serial_write(b" xid=");
    crate::serial_write_u32(transaction_id as u32);
    crate::serial_write(b" retries=");
    crate::serial_write_u32(DNS_MAX_RETRIES as u32);
    crate::serial_write(b" polls_per_attempt=");
    crate::serial_write_u32(DNS_POLL_LIMIT as u32);
    crate::serial_write(b"\r\n");

    match resolve_dns_query(
        server,
        next_hop,
        local_ip,
        transaction_id,
        name,
        &query[..query_length],
    ) {
        Ok(result) => {
            crate::serial_write(b"NORTHSTAR_NET_DNS_SUCCESS name=");
            crate::serial_write(name);
            crate::serial_write(b" address=");
            write_ipv4(result);
            crate::serial_write(b"\r\n");
            crate::console_write(b"DNS A record for ");
            crate::console_write(name);
            crate::console_write(b": ");
            console_write_ipv4(result);
            crate::console_write(b"\r\n");
            0
        }
        Err(ERROR_DNS_NAME_NOT_FOUND) => {
            crate::serial_write(b"NORTHSTAR_NET_DNS_NOT_FOUND name=");
            crate::serial_write(name);
            crate::serial_write(b"\r\n");
            ERROR_DNS_NAME_NOT_FOUND
        }
        Err(ERROR_TIMEOUT) => {
            crate::serial_write(b"NORTHSTAR_NET_DNS_TIMEOUT name=");
            crate::serial_write(name);
            crate::serial_write(b" retries=");
            crate::serial_write_u32(DNS_MAX_RETRIES as u32);
            crate::serial_write(b"\r\n");
            ERROR_TIMEOUT
        }
        Err(error) => error,
    }
}

#[derive(Clone, Copy)]
struct DhcpLease {
    address: [u8; 4],
    netmask: [u8; 4],
    prefix_length: u8,
    broadcast: [u8; 4],
    gateway: Option<[u8; 4]>,
    dns_server: Option<[u8; 4]>,
    dhcp_server: [u8; 4],
    lease_seconds: u32,
    renewal_seconds: Option<u32>,
    rebinding_seconds: Option<u32>,
}

fn validate_lease(reply: &dhcp::Reply) -> Result<DhcpLease, &'static [u8]> {
    if !matches!(reply.message_type, MessageType::Offer | MessageType::Ack) {
        return Err(b"not_offer_or_ack");
    }
    let server = reply
        .server_identifier
        .ok_or(&b"missing_server_identifier"[..])?;
    if !dhcp::is_unicast_ipv4(server) {
        return Err(b"invalid_server_identifier");
    }
    if !dhcp::is_unicast_ipv4(reply.offered_address) {
        return Err(b"invalid_offered_address");
    }
    let netmask = reply.subnet_mask.ok_or(&b"missing_subnet_mask"[..])?;
    let lease_seconds = reply.lease_seconds.ok_or(&b"missing_lease_time"[..])?;
    make_validated_lease(
        reply.offered_address,
        netmask,
        reply.router,
        reply.dns_server,
        server,
        lease_seconds,
        reply.renewal_seconds,
        reply.rebinding_seconds,
    )
}

fn validate_renewal_ack(
    current: DhcpLease,
    reply: &dhcp::Reply,
) -> Result<DhcpLease, &'static [u8]> {
    if reply.message_type != MessageType::Ack {
        return Err(b"not_ack");
    }
    let server = reply
        .server_identifier
        .ok_or(&b"missing_server_identifier"[..])?;
    if !dhcp::is_unicast_ipv4(server) {
        return Err(b"invalid_server_identifier");
    }
    if reply.offered_address != [0; 4] && reply.offered_address != current.address {
        return Err(b"renewal_address_changed");
    }
    let lease_seconds = reply.lease_seconds.ok_or(&b"missing_lease_time"[..])?;
    let netmask = reply.subnet_mask.unwrap_or(current.netmask);
    let gateway = reply.router.or(current.gateway);
    let dns_server = reply.dns_server.or(current.dns_server);
    make_validated_lease(
        current.address,
        netmask,
        gateway,
        dns_server,
        server,
        lease_seconds,
        reply.renewal_seconds,
        reply.rebinding_seconds,
    )
}

fn make_validated_lease(
    address: [u8; 4],
    netmask: [u8; 4],
    gateway: Option<[u8; 4]>,
    dns_server: Option<[u8; 4]>,
    server: [u8; 4],
    lease_seconds: u32,
    renewal_seconds: Option<u32>,
    rebinding_seconds: Option<u32>,
) -> Result<DhcpLease, &'static [u8]> {
    if !dhcp::is_unicast_ipv4(server) {
        return Err(b"invalid_server_identifier");
    }
    if !dhcp::is_unicast_ipv4(address) {
        return Err(b"invalid_offered_address");
    }
    if !dhcp::is_usable_subnet_mask(netmask) {
        return Err(b"invalid_subnet_mask");
    }
    if lease_seconds == 0 {
        return Err(b"zero_lease_time");
    }
    let broadcast = subnet_broadcast(address, netmask);
    let network = subnet_network(address, netmask);
    if address == network || address == broadcast {
        return Err(b"offered_network_or_broadcast_address");
    }
    let gateway = if let Some(router) = gateway {
        if !dhcp::is_unicast_ipv4(router)
            || router == address
            || router == network
            || router == broadcast
            || !same_subnet(router, address, netmask)
        {
            return Err(b"invalid_router_option");
        }
        Some(router)
    } else {
        None
    };
    let dns_server = if let Some(server) = dns_server {
        if !dhcp::is_unicast_ipv4(server) {
            return Err(b"invalid_dns_server");
        }
        Some(server)
    } else {
        None
    };
    Ok(DhcpLease {
        address,
        netmask,
        prefix_length: netmask.iter().map(|octet| octet.count_ones()).sum::<u32>() as u8,
        broadcast,
        gateway,
        dns_server,
        dhcp_server: server,
        lease_seconds,
        renewal_seconds,
        rebinding_seconds,
    })
}

fn resolve_dns_query(
    server: [u8; 4],
    next_hop: [u8; 4],
    local_ip: [u8; 4],
    transaction_id: u16,
    name: &[u8],
    query: &[u8],
) -> Result<[u8; 4], i64> {
    let mut arp_requests = 0usize;
    for poll in 0..DNS_POLL_LIMIT {
        if unsafe { network_stack_mut().arp_lookup(next_hop).is_some() } {
            break;
        }
        if poll % ARP_RETRY_POLLS == 0 && arp_requests < MAX_ARP_REQUESTS {
            let length = match unsafe {
                network_stack_mut().build_arp_request(next_hop, &mut *addr_of_mut!(TRANSMIT_BUFFER))
            } {
                Ok(length) => length,
                Err(_) => return Err(ERROR_IO),
            };
            if let Err(error) =
                unsafe { send_frame_fragmented(&(&*addr_of!(TRANSMIT_BUFFER))[..length]) }
            {
                report_udp_io_error(error);
                return Err(ERROR_IO);
            }
            arp_requests += 1;
        }
        if let Err(error) = poll_once() {
            report_udp_io_error(error);
            return Err(ERROR_IO);
        }
        core::hint::spin_loop();
    }
    if unsafe { network_stack_mut().arp_lookup(next_hop).is_none() } {
        crate::serial_write(b"NORTHSTAR_NET_DNS_ARP_TIMEOUT server=");
        write_ipv4(server);
        crate::serial_write(b" next_hop=");
        write_ipv4(next_hop);
        crate::serial_write(b" requests=");
        crate::serial_write_u32(arp_requests as u32);
        crate::serial_write(b"\r\n");
        return Err(ERROR_TIMEOUT);
    }

    unsafe {
        addr_of_mut!(DNS_QUERY_SERVER).write(server);
        addr_of_mut!(DNS_QUERY_ACTIVE).write(true);
    }
    let result = resolve_dns_query_after_arp(server, local_ip, transaction_id, name, query);
    unsafe { addr_of_mut!(DNS_QUERY_ACTIVE).write(false) };
    result
}

fn resolve_dns_query_after_arp(
    server: [u8; 4],
    local_ip: [u8; 4],
    transaction_id: u16,
    name: &[u8],
    query: &[u8],
) -> Result<[u8; 4], i64> {
    for attempt in 1..=DNS_MAX_RETRIES {
        let frame_length = match unsafe {
            network_stack_mut().build_udp_datagram(
                server,
                DNS_CLIENT_PORT,
                DNS_SERVER_PORT,
                query,
                &mut *addr_of_mut!(TRANSMIT_BUFFER),
            )
        } {
            Ok(length) => length,
            Err(_) => return Err(ERROR_IO),
        };
        if let Err(error) =
            unsafe { send_frame_fragmented(&(&*addr_of!(TRANSMIT_BUFFER))[..frame_length]) }
        {
            report_udp_io_error(error);
            return Err(ERROR_IO);
        }
        crate::serial_write(b"NORTHSTAR_NET_DNS_QUERY attempt=");
        crate::serial_write_u32(attempt as u32);
        crate::serial_write(b"\r\n");

        for _ in 0..DNS_POLL_LIMIT {
            match poll_once() {
                Ok(Some((length, FrameKind::UdpDatagram))) => {
                    if let Some(response) =
                        parse_dns_response_frame(length, server, local_ip, transaction_id, name)
                    {
                        match response {
                            Ok(address) => return Ok(address),
                            Err(dns::Error::NameNotFound) => return Err(ERROR_DNS_NAME_NOT_FOUND),
                            Err(
                                dns::Error::TransactionMismatch
                                | dns::Error::QuestionMismatch
                                | dns::Error::NotResponse,
                            ) => {
                                report_dns_ignore(b"identity_or_question_mismatch");
                            }
                            Err(dns::Error::PacketTooLarge) => {
                                crate::serial_write(b"NORTHSTAR_NET_DNS_TOO_LARGE limit=512\r\n");
                                return Err(ERROR_MESSAGE_TOO_LARGE);
                            }
                            Err(
                                dns::Error::ServerFailure | dns::Error::UnsupportedResponseCode(_),
                            ) => {
                                report_dns_ignore(b"unsupported_response_code");
                                return Err(ERROR_DNS_PROTOCOL);
                            }
                            Err(error) => {
                                crate::serial_write(b"NORTHSTAR_NET_DNS_MALFORMED reason=");
                                crate::serial_write(error.name());
                                crate::serial_write(b"\r\n");
                                return Err(ERROR_DNS_PROTOCOL);
                            }
                        }
                    }
                }
                Ok(Some(_)) | Ok(None) => {}
                Err(error) => {
                    report_udp_io_error(error);
                    return Err(ERROR_IO);
                }
            }
            core::hint::spin_loop();
        }
        crate::serial_write(b"NORTHSTAR_NET_DNS_ATTEMPT_TIMEOUT attempt=");
        crate::serial_write_u32(attempt as u32);
        crate::serial_write(b" polls=");
        crate::serial_write_u32(DNS_POLL_LIMIT as u32);
        crate::serial_write(b"\r\n");
    }
    Err(ERROR_TIMEOUT)
}

fn parse_dns_response_frame(
    frame_length: usize,
    server: [u8; 4],
    local_ip: [u8; 4],
    transaction_id: u16,
    name: &[u8],
) -> Option<Result<[u8; 4], dns::Error>> {
    let receive = unsafe { &*addr_of!(RECEIVE_BUFFER) };
    let frame = receive.get(..frame_length)?;
    let ethernet = network::parse_ethernet_header_reassembled(frame).ok()?;
    let next_hop = unsafe { network_stack_mut().route_next_hop(server).ok() }?;
    let expected_mac = unsafe { network_stack_mut().arp_lookup(next_hop) }?;
    let local_mac = unsafe { network_stack_mut().local_mac() };
    if ethernet.ether_type != network::ETHERNET_TYPE_IPV4
        || ethernet.destination != local_mac
        || ethernet.source != expected_mac
    {
        return None;
    }
    let ipv4 = network::parse_ipv4_packet(&frame[network::ETHERNET_HEADER_BYTES..]).ok()?;
    if ipv4.source != server || ipv4.destination != local_ip || ipv4.protocol != 17 {
        return None;
    }
    let udp = network::parse_udp_packet(ipv4.source, ipv4.destination, ipv4.payload).ok()?;
    if udp.source_port != DNS_SERVER_PORT || udp.destination_port != DNS_CLIENT_PORT {
        return None;
    }
    Some(dns::parse_response(udp.payload, transaction_id, name))
}

fn report_dns_ignore(reason: &[u8]) {
    crate::serial_write(b"NORTHSTAR_NET_DNS_IGNORE reason=");
    crate::serial_write(reason);
    crate::serial_write(b"\r\n");
}

fn send_dhcp_packet(payload: &[u8]) -> Result<(), e1000::Error> {
    let frame_length = match unsafe {
        network_stack_mut().build_dhcp_datagram(payload, &mut *addr_of_mut!(TRANSMIT_BUFFER))
    } {
        Ok(length) => length,
        Err(_) => {
            return Err(e1000::Error::Frame(
                network::FrameError::DestinationBufferTooSmall,
            ))
        }
    };
    send_frame_fragmented(unsafe { &(&*addr_of!(TRANSMIT_BUFFER))[..frame_length] })
}

fn read_dhcp_reply(
    frame_length: usize,
    transaction_id: u32,
    mac: [u8; 6],
) -> Result<(dhcp::Reply, [u8; 4]), dhcp::Error> {
    let receive = unsafe { &*addr_of!(RECEIVE_BUFFER) };
    let frame = receive
        .get(..frame_length)
        .ok_or(dhcp::Error::PacketTooShort)?;
    let ipv4 = network::parse_ipv4_packet(&frame[network::ETHERNET_HEADER_BYTES..])
        .map_err(|_| dhcp::Error::PacketTooShort)?;
    let udp = network::parse_udp_packet(ipv4.source, ipv4.destination, ipv4.payload)
        .map_err(|_| dhcp::Error::PacketTooShort)?;
    if udp.source_port != dhcp::DHCP_SERVER_PORT
        || udp.destination_port != dhcp::DHCP_CLIENT_PORT
        || (ipv4.destination != [255; 4]
            && ipv4.destination != unsafe { network_stack_mut().broadcast_ip() }
            && ipv4.destination != unsafe { network_stack_mut().local_ip() })
    {
        return Err(dhcp::Error::InvalidHardware);
    }
    let reply = dhcp::parse_reply(udp.payload, transaction_id, mac)?;
    Ok((reply, ipv4.source))
}

fn report_dhcp_ignore(reason: &[u8]) {
    crate::serial_write(b"NORTHSTAR_NET_DHCP_IGNORE reason=");
    crate::serial_write(reason);
    crate::serial_write(b"\r\n");
}

fn subnet_network(address: [u8; 4], netmask: [u8; 4]) -> [u8; 4] {
    let address = u32::from_be_bytes(address);
    let mask = u32::from_be_bytes(netmask);
    (address & mask).to_be_bytes()
}

fn subnet_broadcast(address: [u8; 4], netmask: [u8; 4]) -> [u8; 4] {
    let address = u32::from_be_bytes(address);
    let mask = u32::from_be_bytes(netmask);
    ((address & mask) | !mask).to_be_bytes()
}

fn same_subnet(left: [u8; 4], right: [u8; 4], netmask: [u8; 4]) -> bool {
    (u32::from_be_bytes(left) & u32::from_be_bytes(netmask))
        == (u32::from_be_bytes(right) & u32::from_be_bytes(netmask))
}

fn console_write_ipv4(address: [u8; 4]) {
    for (index, octet) in address.into_iter().enumerate() {
        if index != 0 {
            crate::console_write(b".");
        }
        console_write_u32(octet as u32);
    }
}

fn console_write_u32(mut value: u32) {
    let mut digits = [0u8; 10];
    let mut length = 0usize;
    loop {
        digits[length] = b'0' + (value % 10) as u8;
        length += 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    while length != 0 {
        length -= 1;
        crate::console_write(&digits[length..length + 1]);
    }
}

/// Send a complete Ethernet/IPv4 frame as one or more MTU-sized physical frames.
/// ARP and packets already within the MTU retain the driver's ordinary path.
pub(super) fn send_frame_fragmented(frame: &[u8]) -> Result<(), e1000::Error> {
    match network::send_fragmented_ethernet_frame(frame, e1000::send_frame) {
        Ok(()) => Ok(()),
        Err(network::Ipv4TransmitError::Device(error)) => Err(error),
        Err(network::Ipv4TransmitError::Protocol(network::ProtocolError::Ethernet(error))) => {
            Err(e1000::Error::Frame(error))
        }
        Err(network::Ipv4TransmitError::Protocol(_)) => {
            Err(e1000::Error::Frame(network::FrameError::Oversize))
        }
    }
}

#[unsafe(link_section = ".northstar.hot.net_poll")]
fn poll_once() -> Result<Option<(usize, FrameKind)>, e1000::Error> {
    service_dhcp_lifecycle();
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        return Ok(None);
    }
    let receive = unsafe { &mut *addr_of_mut!(RECEIVE_BUFFER) };
    let Some(physical_length) = e1000::receive_frame(receive)? else {
        return Ok(None);
    };
    let now_ticks = monotonic_ticks().unwrap_or(0);
    let reassembly = unsafe {
        let stack = network_stack_mut();
        let local_mac = stack.local_mac();
        let local_ip = stack.local_ip();
        let broadcast_ip = stack.broadcast_ip();
        (&mut *addr_of_mut!(IPV4_REASSEMBLER)).ingest(
            &receive[..physical_length],
            now_ticks,
            local_mac,
            local_ip,
            broadcast_ip,
        )
    };
    let length = match reassembly {
        network::Ipv4ReassemblyOutcome::NotFragment => physical_length,
        network::Ipv4ReassemblyOutcome::Pending => return Ok(None),
        network::Ipv4ReassemblyOutcome::Dropped(reason) => {
            crate::serial_write(b"NORTHSTAR_NET_IPV4_FRAGMENT_DROP reason=");
            crate::serial_write(match reason {
                network::Ipv4ReassemblyDropReason::Malformed => b"malformed",
                network::Ipv4ReassemblyDropReason::NonLocalDestination => b"nonlocal_destination",
                network::Ipv4ReassemblyDropReason::Overlap => b"overlap",
                network::Ipv4ReassemblyDropReason::ConflictingFragments => b"conflicting_fragments",
            });
            crate::serial_write(b"\r\n");
            return Ok(Some((physical_length, FrameKind::Ignored)));
        }
        network::Ipv4ReassemblyOutcome::Complete(index) => {
            match unsafe { (&mut *addr_of_mut!(IPV4_REASSEMBLER)).finish_into(index, receive) } {
                Ok(length) => length,
                Err(_) => {
                    crate::serial_write(b"NORTHSTAR_NET_IPV4_FRAGMENT_DROP reason=materialize\r\n");
                    return Ok(Some((physical_length, FrameKind::Ignored)));
                }
            }
        }
    };
    let outcome = unsafe {
        network_stack_mut().process_frame(&receive[..length], &mut *addr_of_mut!(TRANSMIT_BUFFER))
    };
    let Ok(outcome) = outcome else {
        // The receive descriptor has been recycled by the driver. Malformed or
        // unsupported frames are dropped without growing state or blocking.
        crate::serial_write(b"NORTHSTAR_NET_OS_DROP reason=malformed_or_unsupported_frame\r\n");
        return Ok(Some((length, FrameKind::Ignored)));
    };
    match outcome.kind {
        FrameKind::ArpRequest => crate::serial_write(b"NORTHSTAR_NET_OS_RX kind=arp_request\r\n"),
        FrameKind::ArpReply => crate::serial_write(b"NORTHSTAR_NET_OS_RX kind=arp_reply\r\n"),
        FrameKind::IcmpEchoRequest => {
            crate::serial_write(b"NORTHSTAR_NET_OS_RX kind=icmp_echo_request\r\n")
        }
        FrameKind::IcmpEchoReply => {
            crate::serial_write(b"NORTHSTAR_NET_OS_RX kind=icmp_echo_reply\r\n")
        }
        FrameKind::UdpDatagram => {
            crate::serial_write(b"NORTHSTAR_NET_OS_RX kind=udp_datagram\r\n");
            let active_dns_reply = unsafe {
                addr_of!(DNS_QUERY_ACTIVE).read()
                    && is_active_dns_reply_candidate(length, addr_of!(DNS_QUERY_SERVER).read())
            };
            if active_dns_reply {
                crate::serial_write(b"NORTHSTAR_NET_DNS_RX candidate=1\r\n");
            } else if !queue_user_udp(length) {
                queue_pending_udp(length);
            }
        }
        FrameKind::DhcpDatagram => {
            crate::serial_write(b"NORTHSTAR_NET_OS_RX kind=dhcp_datagram\r\n");
            handle_dhcp_lifecycle_reply(length);
        }
        FrameKind::TcpSegment => tcp_service_frame(length),
        FrameKind::UnsupportedIpv4Protocol => {
            crate::serial_write(b"NORTHSTAR_NET_OS_RX kind=unsupported_ipv4_protocol\r\n")
        }
        FrameKind::Ignored => {}
    }
    if let Some(response_length) = outcome.response_len {
        send_frame_fragmented(unsafe { &(&*addr_of!(TRANSMIT_BUFFER))[..response_length] })?;
        if outcome.kind == FrameKind::IcmpEchoRequest {
            crate::serial_write(b"NORTHSTAR_NET_ECHO_SERVED\r\n");
        } else if outcome.kind == FrameKind::UnsupportedIpv4Protocol {
            crate::serial_write(b"NORTHSTAR_NET_ICMP_UNREACHABLE_TX type=3 code=2\r\n");
        }
    }
    Ok(Some((length, outcome.kind)))
}

fn queue_user_udp(frame_length: usize) -> bool {
    let receive = unsafe { &*addr_of!(RECEIVE_BUFFER) };
    let Some(frame) = receive.get(..frame_length) else {
        return false;
    };
    let Ok(ipv4) = network::parse_ipv4_packet(&frame[network::ETHERNET_HEADER_BYTES..]) else {
        return false;
    };
    let Ok(udp) = network::parse_udp_packet(ipv4.source, ipv4.destination, ipv4.payload) else {
        return false;
    };
    let Some(index) = (0..USER_UDP_SOCKET_COUNT).find(|index| {
        let socket = user_udp_socket(*index);
        socket.in_use
            && socket.bound
            && socket.local_port == udp.destination_port
            && socket.local_ip == ipv4.destination
    }) else {
        return false;
    };
    let socket = user_udp_socket_mut(index);
    if socket.datagram_ready {
        crate::serial_write(b"NORTHSTAR_NET_UDP_USER_QUEUE_DROP reason=one_slot_full port=");
        crate::serial_write_u32(udp.destination_port as u32);
        crate::serial_write(b"\r\n");
        return true;
    }
    let stored_length = udp.payload.len().min(USER_UDP_MAX_DATAGRAM_BYTES);
    socket.source_ip = ipv4.source;
    socket.source_port = udp.source_port;
    socket.datagram_length = udp.payload.len();
    socket.datagram_stored_length = stored_length;
    socket.datagram_payload[..stored_length].copy_from_slice(&udp.payload[..stored_length]);
    socket.datagram_ready = true;
    true
}

fn is_active_dns_reply_candidate(frame_length: usize, server: [u8; 4]) -> bool {
    let receive = unsafe { &*addr_of!(RECEIVE_BUFFER) };
    let Some(frame) = receive.get(..frame_length) else {
        return false;
    };
    let Ok(ethernet) = network::parse_ethernet_header_reassembled(frame) else {
        return false;
    };
    if ethernet.ether_type != network::ETHERNET_TYPE_IPV4 {
        return false;
    }
    let Ok(ipv4) = network::parse_ipv4_packet(&frame[network::ETHERNET_HEADER_BYTES..]) else {
        return false;
    };
    if ipv4.source != server
        || ipv4.destination != unsafe { network_stack_mut().local_ip() }
        || ipv4.protocol != 17
    {
        return false;
    }
    let Ok(udp) = network::parse_udp_packet(ipv4.source, ipv4.destination, ipv4.payload) else {
        return false;
    };
    udp.source_port == DNS_SERVER_PORT && udp.destination_port == DNS_CLIENT_PORT
}

fn queue_pending_udp(frame_length: usize) {
    let receive = unsafe { &*addr_of!(RECEIVE_BUFFER) };
    let Some(frame) = receive.get(..frame_length) else {
        return;
    };
    let Ok(ipv4) = network::parse_ipv4_packet(&frame[network::ETHERNET_HEADER_BYTES..]) else {
        return;
    };
    let Ok(udp) = network::parse_udp_packet(ipv4.source, ipv4.destination, ipv4.payload) else {
        return;
    };
    let pending = unsafe { &mut *addr_of_mut!(PENDING_UDP) };
    if pending.ready {
        crate::serial_write(b"NORTHSTAR_NET_UDP_QUEUE_DROP reason=one_slot_full\r\n");
        return;
    }
    pending.source_ip = ipv4.source;
    pending.source_port = udp.source_port;
    pending.destination_port = udp.destination_port;
    pending.length = udp.payload.len();
    let stored_length = udp.payload.len().min(pending.payload.len());
    pending.payload[..stored_length].copy_from_slice(&udp.payload[..stored_length]);
    pending.ready = true;
}

fn take_pending_udp(index: usize, port: u16, output_address: u64, capacity: usize) -> Option<i64> {
    let pending = unsafe { &mut *addr_of_mut!(PENDING_UDP) };
    if !pending.ready {
        return None;
    }
    if pending.destination_port != port {
        crate::serial_write(b"NORTHSTAR_NET_UDP_QUEUE_DROP reason=unmatched_port\r\n");
        pending.ready = false;
        return None;
    }
    if pending.length > capacity {
        crate::serial_write(b"NORTHSTAR_NET_UDP_RECV_TRUNCATED port=");
        crate::serial_write_u32(port as u32);
        crate::serial_write(b" bytes=");
        crate::serial_write_u32(pending.length as u32);
        crate::serial_write(b" capacity=");
        crate::serial_write_u32(capacity as u32);
        crate::serial_write(b"\r\n");
        pending.ready = false;
        return Some(ERROR_MESSAGE_TOO_LARGE);
    }
    let source_ip = pending.source_ip;
    let source_port = pending.source_port;
    let length = pending.length;
    let copied = super::copy_to_user(index, output_address, &pending.payload[..length]);
    pending.ready = false;
    if !copied {
        return Some(ERROR_BAD_ADDRESS);
    }
    crate::serial_write(b"NORTHSTAR_NET_UDP_RX src=");
    write_ipv4(source_ip);
    crate::serial_write(b" src_port=");
    crate::serial_write_u32(source_port as u32);
    crate::serial_write(b" dst_port=");
    crate::serial_write_u32(port as u32);
    crate::serial_write(b" bytes=");
    crate::serial_write_u32(length as u32);
    crate::serial_write(b" checksum=valid\r\n");
    Some(length as i64)
}

fn matches_expected_reply(
    length: usize,
    target: [u8; 4],
    next_hop: [u8; 4],
    local_ip: [u8; 4],
    identifier: u16,
    sequence: u16,
) -> bool {
    let receive = unsafe { &*addr_of!(RECEIVE_BUFFER) };
    let Some(frame) = receive.get(..length) else {
        return false;
    };
    let Ok(ethernet) = network::parse_ethernet_header_reassembled(frame) else {
        return false;
    };
    if ethernet.ether_type != network::ETHERNET_TYPE_IPV4
        || unsafe { network_stack_mut().arp_lookup(next_hop) } != Some(ethernet.source)
    {
        return false;
    }
    let Ok(ipv4) = network::parse_ipv4_packet(&frame[network::ETHERNET_HEADER_BYTES..]) else {
        return false;
    };
    if ipv4.source != target || ipv4.destination != local_ip || ipv4.protocol != 1 {
        return false;
    }
    let Ok(icmp) = network::parse_icmp_packet(ipv4.payload) else {
        return false;
    };
    icmp.kind == 0
        && icmp.code == 0
        && icmp.identifier == identifier
        && icmp.sequence == sequence
        && icmp.payload == PING_PAYLOAD
}

fn read_user_ipv4(index: usize, address: u64) -> Result<[u8; 4], i64> {
    let mut text = [0u8; 15];
    let mut length = 0usize;
    for offset in 0..=text.len() {
        let source = address.checked_add(offset as u64).ok_or(-14)?;
        let mut byte = [0u8; 1];
        if !super::copy_from_user(index, source, &mut byte) {
            return Err(-14);
        }
        if byte[0] == 0 {
            return parse_ipv4(&text[..length]).ok_or(-22);
        }
        if offset == text.len() {
            return Err(-22);
        }
        text[length] = byte[0];
        length += 1;
    }
    Err(-22)
}

fn parse_ipv4(text: &[u8]) -> Option<[u8; 4]> {
    let mut address = [0u8; 4];
    let mut octet = 0usize;
    let mut value = 0u16;
    let mut digits = 0usize;
    for &byte in text {
        if byte == b'.' {
            if digits == 0 || octet >= 3 {
                return None;
            }
            address[octet] = value as u8;
            octet += 1;
            value = 0;
            digits = 0;
        } else if (b'0'..=b'9').contains(&byte) {
            if digits >= 3 {
                return None;
            }
            value = value * 10 + (byte - b'0') as u16;
            if value > 255 {
                return None;
            }
            digits += 1;
        } else {
            return None;
        }
    }
    if octet != 3 || digits == 0 {
        return None;
    }
    address[3] = value as u8;
    Some(address)
}

fn read_user_text(index: usize, address: u64, output: &mut [u8]) -> Result<usize, i64> {
    for offset in 0..=output.len() {
        let source = address
            .checked_add(offset as u64)
            .ok_or(ERROR_BAD_ADDRESS)?;
        let mut byte = [0u8; 1];
        if !super::copy_from_user(index, source, &mut byte) {
            return Err(ERROR_BAD_ADDRESS);
        }
        if byte[0] == 0 {
            return Ok(offset);
        }
        if offset == output.len() {
            return Err(ERROR_TOO_LARGE);
        }
        output[offset] = byte[0];
    }
    Err(ERROR_TOO_LARGE)
}

fn parse_udp_send_arguments<'a>(text: &'a [u8]) -> Option<([u8; 4], u16, u16, &'a [u8])> {
    let mut cursor = 0usize;
    let address = take_udp_token(text, &mut cursor)?;
    let source_port = parse_udp_port(take_udp_token(text, &mut cursor)?)?;
    let destination_port = parse_udp_port(take_udp_token(text, &mut cursor)?)?;
    while cursor < text.len() && text[cursor] == b' ' {
        cursor += 1;
    }
    let payload = text.get(cursor..)?;
    if payload.is_empty() || payload.iter().any(|byte| !(0x20..=0x7e).contains(byte)) {
        return None;
    }
    Some((parse_ipv4(address)?, source_port, destination_port, payload))
}

fn parse_tcp_echo_arguments(text: &[u8]) -> Option<([u8; 4], u16, &[u8])> {
    let mut cursor = 0usize;
    let address = parse_ipv4(take_udp_token(text, &mut cursor)?)?;
    let destination_port = parse_udp_port(take_udp_token(text, &mut cursor)?)?;
    while cursor < text.len() && text[cursor] == b' ' {
        cursor += 1;
    }
    let payload = text.get(cursor..)?;
    if payload.is_empty() || payload.iter().any(|byte| !(0x20..=0x7e).contains(byte)) {
        return None;
    }
    Some((address, destination_port, payload))
}

fn take_udp_token<'a>(text: &'a [u8], cursor: &mut usize) -> Option<&'a [u8]> {
    while *cursor < text.len() && text[*cursor] == b' ' {
        *cursor += 1;
    }
    let start = *cursor;
    while *cursor < text.len() && text[*cursor] != b' ' {
        *cursor += 1;
    }
    (start < *cursor).then_some(&text[start..*cursor])
}

fn parse_udp_port(text: &[u8]) -> Option<u16> {
    if text.is_empty() || text.len() > 5 {
        return None;
    }
    let mut port = 0u16;
    for &byte in text {
        if !(b'0'..=b'9').contains(&byte) {
            return None;
        }
        port = port.checked_mul(10)?.checked_add((byte - b'0') as u16)?;
    }
    (port != 0).then_some(port)
}

unsafe fn network_stack_mut() -> &'static mut NetworkStack {
    unsafe { (*addr_of_mut!(NETWORK_STACK)).assume_init_mut() }
}

fn write_ipv4(address: [u8; 4]) {
    for (index, octet) in address.into_iter().enumerate() {
        if index != 0 {
            crate::serial_write(b".");
        }
        crate::serial_write_u32(octet as u32);
    }
}

fn report_io_error(error: e1000::Error) {
    crate::serial_write(b"NORTHSTAR_NET_PING_IO_ERROR reason=");
    crate::serial_write(e1000::error_name(error));
    crate::serial_write(b"\r\n");
}

fn report_udp_io_error(error: e1000::Error) {
    crate::serial_write(b"NORTHSTAR_NET_UDP_IO_ERROR reason=");
    crate::serial_write(e1000::error_name(error));
    crate::serial_write(b"\r\n");
}

fn report_tcp_io_error(error: e1000::Error) {
    crate::serial_write(b"NORTHSTAR_NET_TCP_IO_ERROR reason=");
    crate::serial_write(e1000::error_name(error));
    crate::serial_write(b"\r\n");
}
