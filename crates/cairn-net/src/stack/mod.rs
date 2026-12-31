//! Userspace dual-stack Ethernet / ARP / NDP / IPv4 / IPv6 / ICMP / ICMPv6 / UDP / TCP
//! network stack (`NetStack`).

mod arp_icmp;
mod dhcp;
mod http;
mod tcp;
mod udp_dns;
#[cfg(test)]
mod tests;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use cairn_crypto::Sha256;

use crate::ipv6::{
    ETHERTYPE_IPV6, ICMPV6_ECHO_REPLY, ICMPV6_ECHO_REQUEST, ICMPV6_NEIGHBOR_ADVERTISEMENT,
    ICMPV6_NEIGHBOR_SOLICITATION, ICMPV6_ROUTER_ADVERTISEMENT, IPV6_HEADER_LEN, IPV6_NEXT_ICMPV6,
    IPV6_NEXT_TCP, IPV6_NEXT_UDP, Ipv6Addr, Ipv6Header, NeighborAdvertisement,
    encode_icmpv6_echo, encode_neighbor_advertisement, parse_icmpv6_echo, parse_ipv6,
    parse_neighbor_advertisement, parse_neighbor_solicitation, parse_router_advertisement,
    parse_tcp_v6, parse_udp_v6,
};
use crate::proto::{
    ARP_OP_REPLY, ARP_OP_REQUEST, ArpPacket, ETH_ARP, ETH_HEADER_LEN, ETH_IPV4, EthHeader,
    ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, IPV4_HEADER_LEN,
    IpAddr, Ipv4Addr, MAC_BROADCAST, NetConfig, checksum16, encode_eth, encode_icmp_echo,
    parse_icmp_echo, parse_ipv4, parse_tcp, parse_udp,
};
use crate::virtio_net::NetDevice;

pub use http::{ParsedUrl, parse_url};
pub use tcp::{TCP_MAX_RX_WINDOW, TcpState};

use tcp::TcpConn;
use udp_dns::UdpDatagram;

const RX_SCRATCH_LEN: usize = 2048;
const MAX_LOOPBACK_FRAMES: usize = 128;
const MAX_UDP_INBOX: usize = 128;
const MAX_ICMP_REPLIES: usize = 32;
const MAX_ARP_ENTRIES: usize = 64;
const MAX_ARP_PENDING: usize = 16;
const MAX_NDP_ENTRIES: usize = 64;
const MAX_NDP_PENDING: usize = 16;
const DEFAULT_ARP_POLLS: usize = 1024;
/// Default wall-clock baseline (`2026-01-01T00:00:00Z`) used by [`NetStack::https_get`]
/// when callers have not explicitly configured wall-clock time via [`NetStack::set_wall_clock_unix_secs`].
const DEFAULT_WALL_CLOCK_UNIX_SECS: u64 = 1_767_225_600;

static GLOBAL_ISN_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Lightweight TIME_WAIT record stored outside `tcp_conns` so closed connections release
/// their heavy `TcpConn` slot and `conn_id` immediately (preventing `conn_id >= 1024`
/// `NetReadinessPage` overflow and O(N) retransmit scans under high `Connection: close` churn).
#[derive(Clone, Copy, Debug)]
pub(super) struct TimeWaitEntry {
    pub(super) remote_mac: [u8; 6],
    pub(super) snd_nxt: u32,
    pub(super) rcv_nxt: u32,
    pub(super) expires_at: u64,
}

/// Userspace dual-stack TCP/IP (IPv4 + IPv6) stack driven over any [`NetDevice`].
pub struct NetStack<D: NetDevice> {
    device: D,
    config: NetConfig,
    ipv6_link_local: Ipv6Addr,
    ipv6_global: Option<Ipv6Addr>,
    ipv6_router: Option<(Ipv6Addr, [u8; 6])>,
    arp_table: VecDeque<(Ipv4Addr, [u8; 6])>,
    arp_pending: VecDeque<Ipv4Addr>,
    ndp_table: VecDeque<(Ipv6Addr, [u8; 6])>,
    ndp_pending: VecDeque<Ipv6Addr>,
    ephemeral_port: u16,
    ip_id: u16,
    icmp_id: u16,
    dns_id: u16,
    isn_secret: [u8; 32],
    isn_counter: u64,
    poll_ticks: u64,
    monotonic_ms: Option<u64>,
    last_retransmit_ms: Option<u64>,
    wall_clock_unix_secs: u64,
    icmp_replies: VecDeque<(Ipv4Addr, u16, u16)>,
    icmpv6_replies: VecDeque<(Ipv6Addr, u16, u16)>,
    udp_inbox: VecDeque<UdpDatagram>,
    loopback_rx: VecDeque<Vec<u8>>,
    /// Reusable RX frame buffer to avoid a 2 KiB stack zero-fill on every `poll_one_frame`.
    rx_scratch: Vec<u8>,
    tcp_listeners: Vec<u16>,
    tcp_v6_only_listeners: Vec<u16>,
    tcp_conns: Vec<Option<TcpConn>>,
    tcp_index: BTreeMap<(u16, IpAddr, u16), usize>,
    tcp_free_slots: Vec<usize>,
    /// Compact RFC 9293 TIME_WAIT table indexed by `(local_port, remote_ip, remote_port)`.
    tcp_time_wait: BTreeMap<(u16, IpAddr, u16), TimeWaitEntry>,
    /// FIFO expiry queue `((local_port, remote_ip, remote_port), expires_at)` for O(expired) cleanup.
    tcp_time_wait_queue: VecDeque<((u16, IpAddr, u16), u64)>,
    /// FIFO queue of `tcp_conns` slot indices currently in `TcpState::TimeWait` eligible for
    /// O(1) offload into `tcp_time_wait` when `tcp_conns.len() >= 32`.
    tcp_time_wait_slots: VecDeque<usize>,
    tcp_accept_queue: VecDeque<(u16, usize)>,
    tcp_rx_ready: [u64; 16],
    tcp_readiness_dirty: bool,
}

impl<D: NetDevice> NetStack<D> {
    /// Creates a new dual-stack [`NetStack`] bound to `device` and `config`.
    ///
    /// Automatically derives the RFC 4291 EUI-64 link-local IPv6 address (`fe80::...`) from
    /// `device.mac()`.
    pub fn new(device: D, config: NetConfig) -> Self {
        let mac = device.mac();
        let ipv6_link_local = Ipv6Addr::from_eui64_link_local(mac);
        let global_seq = GLOBAL_ISN_COUNTER.fetch_add(1, Ordering::Relaxed);
        let stack_addr = (&config as *const NetConfig) as usize as u64;

        let mut h = Sha256::new();
        h.update(b"cairn-tcp-isn-secret-v1");
        h.update(&mac);
        h.update(&config.ip.0);
        h.update(&config.mask.0);
        h.update(&config.gateway.0);
        h.update(&ipv6_link_local.0);
        h.update(&global_seq.to_le_bytes());
        h.update(&stack_addr.to_le_bytes());
        let isn_secret = h.finalize();

        Self {
            device,
            config,
            ipv6_link_local,
            ipv6_global: None,
            ipv6_router: None,
            arp_table: VecDeque::new(),
            arp_pending: VecDeque::new(),
            ndp_table: VecDeque::new(),
            ndp_pending: VecDeque::new(),
            ephemeral_port: 49152,
            ip_id: 1,
            icmp_id: 0xCA1A,
            dns_id: 0x5301,
            isn_secret,
            isn_counter: 0,
            poll_ticks: 0,
            monotonic_ms: None,
            last_retransmit_ms: None,
            wall_clock_unix_secs: DEFAULT_WALL_CLOCK_UNIX_SECS,
            icmp_replies: VecDeque::new(),
            icmpv6_replies: VecDeque::new(),
            udp_inbox: VecDeque::new(),
            loopback_rx: VecDeque::new(),
            rx_scratch: alloc::vec![0u8; RX_SCRATCH_LEN],
            tcp_listeners: Vec::new(),
            tcp_v6_only_listeners: Vec::new(),
            tcp_conns: Vec::new(),
            tcp_index: BTreeMap::new(),
            tcp_free_slots: Vec::new(),
            tcp_time_wait: BTreeMap::new(),
            tcp_time_wait_queue: VecDeque::new(),
            tcp_time_wait_slots: VecDeque::new(),
            tcp_accept_queue: VecDeque::new(),
            tcp_rx_ready: [0u64; 16],
            tcp_readiness_dirty: false,
        }
    }

    /// Configures the stack's wall-clock Unix timestamp (seconds since 1970-01-01 UTC)
    /// used by strict-by-default [`Self::https_get`] certificate validity checks and mixed
    /// into TCP ISN entropy.
    pub fn set_wall_clock_unix_secs(&mut self, now_unix_secs: u64) {
        self.wall_clock_unix_secs = now_unix_secs;
        self.mix_isn_entropy(&now_unix_secs.to_le_bytes());
    }

    /// Returns the stack's configured wall-clock Unix timestamp.
    #[inline]
    pub fn wall_clock_unix_secs(&self) -> u64 {
        self.wall_clock_unix_secs
    }

    /// Mixes additional caller-provided runtime entropy (e.g. hardware RNG bytes or
    /// monotonic timer samples) into the stack's RFC 6528 TCP ISN secret.
    pub fn mix_isn_entropy(&mut self, seed: &[u8]) {
        let mut h = Sha256::new();
        h.update(b"cairn-tcp-isn-reseed");
        h.update(&self.isn_secret);
        h.update(&self.poll_ticks.to_le_bytes());
        h.update(seed);
        self.isn_secret = h.finalize();
    }

    #[inline]
    pub fn device(&self) -> &D {
        &self.device
    }

    #[inline]
    pub fn device_mut(&mut self) -> &mut D {
        &mut self.device
    }

    #[inline]
    pub fn config(&self) -> NetConfig {
        self.config
    }

    /// Updates the stack's active IPv4 [`NetConfig`] (e.g. after DHCPv4 lease acquisition),
    /// clearing cached ARP entries if the interface configuration changed.
    pub fn set_config(&mut self, config: NetConfig) {
        if self.config != config {
            self.config = config;
            self.arp_table.clear();
            self.arp_pending.clear();
            self.mix_isn_entropy(&config.ip.0);
        }
    }

    /// Returns this interface's EUI-64 link-local IPv6 address (`fe80::...`).
    #[inline]
    pub const fn ipv6_link_local(&self) -> Ipv6Addr {
        self.ipv6_link_local
    }

    /// Returns this interface's configured or SLAAC-learned global/ULA IPv6 address, if any.
    #[inline]
    pub const fn ipv6_global(&self) -> Option<Ipv6Addr> {
        self.ipv6_global
    }

    /// Configures (or clears) this interface's global/ULA IPv6 address.
    pub fn set_ipv6_global(&mut self, addr: Option<Ipv6Addr>) {
        if self.ipv6_global != addr {
            self.ipv6_global = addr;
            if let Some(a) = addr {
                self.mix_isn_entropy(&a.0);
            }
        }
    }

    /// Returns the default IPv6 router `(link_local_ip, mac)`, if configured or learned via RA.
    #[inline]
    pub const fn ipv6_router(&self) -> Option<(Ipv6Addr, [u8; 6])> {
        self.ipv6_router
    }

    /// Explicitly configures (or clears) the default IPv6 router `(ip, mac)`.
    pub fn set_ipv6_router(&mut self, router: Option<(Ipv6Addr, [u8; 6])>) {
        self.ipv6_router = router;
        if let Some((ip, mac)) = router {
            self.ndp_insert(ip, mac);
        }
    }

    /// Configures a real-time monotonic millisecond clock source for TCP RTT/RTO estimation
    /// and `TIME_WAIT` expiration. When unset (the default), timers advance in `poll_once()`
    /// tick units.
    #[inline]
    pub fn set_monotonic_ms(&mut self, now_ms: u64) {
        self.monotonic_ms = Some(now_ms);
    }

    /// Returns the current TCP timer clock value (milliseconds if [`Self::set_monotonic_ms`]
    /// has been called, otherwise `poll_ticks`).
    #[inline]
    pub(super) fn now_tcp_ticks(&self) -> u64 {
        self.monotonic_ms.unwrap_or(self.poll_ticks)
    }

    #[inline]
    pub(super) fn uses_realtime_ms(&self) -> bool {
        self.monotonic_ms.is_some()
    }

    #[inline]
    pub fn mac(&self) -> [u8; 6] {
        self.device.mac()
    }

    /// Consumes the stack and returns the underlying [`NetDevice`].
    pub fn into_device(self) -> D {
        self.device
    }

    fn next_ip_id(&mut self) -> u16 {
        let id = self.ip_id;
        self.ip_id = self.ip_id.wrapping_add(1);
        id
    }

    fn alloc_ephemeral_port(&mut self) -> u16 {
        let port = self.ephemeral_port;
        self.ephemeral_port = if self.ephemeral_port == u16::MAX {
            49152
        } else {
            self.ephemeral_port + 1
        };
        port
    }

    pub(super) fn next_isn_ip(&mut self, local_port: u16, remote_ip: IpAddr, remote_port: u16) -> u32 {
        self.isn_counter = self.isn_counter.wrapping_add(1);
        let global_seq = GLOBAL_ISN_COUNTER.fetch_add(1, Ordering::Relaxed);

        let mut h = Sha256::new();
        h.update(b"cairn-tcp-isn-rfc6528");
        h.update(&self.isn_secret);
        match remote_ip {
            IpAddr::V4(b) => {
                h.update(&self.config.ip.0);
                h.update(&b);
            }
            IpAddr::V6(b) => {
                h.update(&self.ipv6_link_local.0);
                h.update(&b);
            }
        }
        h.update(&local_port.to_be_bytes());
        h.update(&remote_port.to_be_bytes());
        h.update(&self.isn_counter.to_le_bytes());
        h.update(&self.poll_ticks.to_le_bytes());
        h.update(&self.wall_clock_unix_secs.to_le_bytes());
        h.update(&global_seq.to_le_bytes());
        let digest = h.finalize();
        u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
    }

    #[cfg(test)]
    fn next_isn(&mut self, local_port: u16, remote_ip: Ipv4Addr, remote_port: u16) -> u32 {
        self.next_isn_ip(local_port, IpAddr::V4(remote_ip.0), remote_port)
    }

    fn next_dns_id(&mut self) -> u16 {
        let id = self.dns_id;
        self.dns_id = self.dns_id.wrapping_add(1);
        if self.dns_id == 0 {
            self.dns_id = 1;
        }
        id
    }

    pub(super) fn next_dhcp_xid(&mut self) -> u32 {
        let xid = self.next_isn_ip(
            crate::dhcp::DHCP_CLIENT_PORT,
            IpAddr::V4(Ipv4Addr::BROADCAST.0),
            crate::dhcp::DHCP_SERVER_PORT,
        );
        if xid == 0 { 0xCA1A_2131 } else { xid }
    }

    #[inline]
    pub(super) fn is_local_loopback(&self, dst_ip: Ipv4Addr) -> bool {
        dst_ip == Ipv4Addr::LOCALHOST || dst_ip == self.config.ip
    }

    /// Returns `true` if `addr` belongs to this interface (`::1`, link-local, or global IPv6).
    #[inline]
    pub fn is_local_ipv6(&self, addr: Ipv6Addr) -> bool {
        addr == Ipv6Addr::LOOPBACK
            || addr == self.ipv6_link_local
            || self.ipv6_global == Some(addr)
    }

    #[inline]
    pub(super) fn is_local_loopback_ip(&self, dst_ip: IpAddr) -> bool {
        match dst_ip {
            IpAddr::V4(b) => self.is_local_loopback(Ipv4Addr(b)),
            IpAddr::V6(b) => self.is_local_ipv6(Ipv6Addr(b)),
        }
    }

    /// Selects the appropriate source IPv6 address for reaching `dst`.
    #[inline]
    pub fn select_ipv6_src(&self, dst: Ipv6Addr) -> Ipv6Addr {
        if dst == Ipv6Addr::LOOPBACK {
            Ipv6Addr::LOOPBACK
        } else if dst.is_link_local() || dst.is_multicast() {
            self.ipv6_link_local
        } else if let Some(global) = self.ipv6_global {
            global
        } else {
            self.ipv6_link_local
        }
    }

    #[inline]
    pub(super) fn transmit_frame_staged_ip(
        &mut self,
        dst_ip: IpAddr,
        frame: &[u8],
    ) -> Result<(), i64> {
        if self.is_local_loopback_ip(dst_ip) {
            if self.loopback_rx.len() >= MAX_LOOPBACK_FRAMES {
                self.loopback_rx.pop_front();
            }
            self.loopback_rx.push_back(frame.to_vec());
            Ok(())
        } else {
            self.device.stage_frame(frame)
        }
    }

    #[inline]
    pub(super) fn transmit_frame_csum_ip(
        &mut self,
        dst_ip: IpAddr,
        frame: &[u8],
        csum_start: u16,
        csum_offset: u16,
        staged: bool,
    ) -> Result<(), i64> {
        if self.is_local_loopback_ip(dst_ip) {
            if self.loopback_rx.len() >= MAX_LOOPBACK_FRAMES {
                self.loopback_rx.pop_front();
            }
            self.loopback_rx.push_back(frame.to_vec());
            Ok(())
        } else {
            self.device.stage_frame_csum(frame, csum_start, csum_offset)?;
            if !staged {
                self.device.flush_tx();
            }
            Ok(())
        }
    }

    #[inline]
    pub(super) fn transmit_frame_ip(&mut self, dst_ip: IpAddr, frame: &[u8]) -> Result<(), i64> {
        if self.is_local_loopback_ip(dst_ip) {
            if self.loopback_rx.len() >= MAX_LOOPBACK_FRAMES {
                self.loopback_rx.pop_front();
            }
            self.loopback_rx.push_back(frame.to_vec());
            Ok(())
        } else {
            self.device.send_frame(frame)
        }
    }

    #[inline]
    pub(super) fn transmit_frame(&mut self, dst_ip: Ipv4Addr, frame: &[u8]) -> Result<(), i64> {
        self.transmit_frame_ip(IpAddr::V4(dst_ip.0), frame)
    }

    pub(super) fn send_ipv4_frame_from(
        &mut self,
        dst_mac: [u8; 6],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        protocol: u8,
        payload: &[u8],
    ) -> Result<(), i64> {
        let total_len = ETH_HEADER_LEN + IPV4_HEADER_LEN + payload.len();
        if total_len > RX_SCRATCH_LEN {
            return Err(cairn_abi::errno::ERR_INVAL);
        }
        let id = self.next_ip_id();
        let our_mac = self.mac();
        let mut frame = [0u8; RX_SCRATCH_LEN];
        // Ethernet II header (14 B)
        frame[0..6].copy_from_slice(&dst_mac);
        frame[6..12].copy_from_slice(&our_mac);
        frame[12..14].copy_from_slice(&ETH_IPV4.to_be_bytes());
        // IPv4 header (20 B)
        let ip_total = (IPV4_HEADER_LEN + payload.len()) as u16;
        let ip = &mut frame[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV4_HEADER_LEN];
        ip[0] = 0x45;
        ip[1] = 0;
        ip[2..4].copy_from_slice(&ip_total.to_be_bytes());
        ip[4..6].copy_from_slice(&id.to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
        ip[8] = 64;
        ip[9] = protocol;
        ip[10..12].copy_from_slice(&0u16.to_be_bytes());
        ip[12..16].copy_from_slice(&src_ip.0);
        ip[16..20].copy_from_slice(&dst_ip.0);
        let csum = checksum16(ip);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());
        // Payload
        frame[ETH_HEADER_LEN + IPV4_HEADER_LEN..total_len].copy_from_slice(payload);
        self.transmit_frame(dst_ip, &frame[..total_len])
    }

    fn send_ipv4_frame(
        &mut self,
        dst_mac: [u8; 6],
        dst_ip: Ipv4Addr,
        protocol: u8,
        payload: &[u8],
    ) -> Result<(), i64> {
        self.send_ipv4_frame_from(dst_mac, self.config.ip, dst_ip, protocol, payload)
    }

    pub(super) fn send_ipv6_frame_from(
        &mut self,
        dst_mac: [u8; 6],
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        next_header: u8,
        hop_limit: u8,
        payload: &[u8],
    ) -> Result<(), i64> {
        let total_len = ETH_HEADER_LEN + IPV6_HEADER_LEN + payload.len();
        if total_len > RX_SCRATCH_LEN || payload.len() > u16::MAX as usize {
            return Err(cairn_abi::errno::ERR_INVAL);
        }
        let our_mac = self.mac();
        let mut frame = [0u8; RX_SCRATCH_LEN];
        frame[0..6].copy_from_slice(&dst_mac);
        frame[6..12].copy_from_slice(&our_mac);
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());

        let hdr = Ipv6Header {
            traffic_class: 0,
            flow_label: 0,
            payload_len: payload.len() as u16,
            next_header,
            hop_limit,
            src: src_ip,
            dst: dst_ip,
        };
        frame[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV6_HEADER_LEN].copy_from_slice(&hdr.encode());
        frame[ETH_HEADER_LEN + IPV6_HEADER_LEN..total_len].copy_from_slice(payload);
        self.transmit_frame_ip(IpAddr::V6(dst_ip.0), &frame[..total_len])
    }

    /// Polls the underlying [`NetDevice`] (and local loopback queue) for a single incoming
    /// Ethernet frame and processes ARP, IPv4, IPv6, NDP, ICMP/ICMPv6, UDP, TCP state
    /// transitions, and TCP retransmission timers.
    ///
    /// Returns `Ok(true)` if a frame was received and processed, or `Ok(false)` if idle.
    pub fn poll_once(&mut self) -> Result<bool, i64> {
        self.poll_ticks = self.poll_ticks.wrapping_add(1);
        let got = self.poll_one_frame()?;
        self.device.flush_tx();
        self.device.flush_rx();
        self.tcp_retransmit_tick();
        Ok(got)
    }

    /// Drains up to `max_frames` queued incoming Ethernet frames (local loopback + NIC RX
    /// ring) in a single burst, flushing staged TX control replies, RX refills, and TCP
    /// retransmission timers once at the end.
    pub fn poll_drain(&mut self, max_frames: usize) -> Result<usize, i64> {
        self.poll_ticks = self.poll_ticks.wrapping_add(1);
        let mut drained = 0usize;
        let limit = max_frames.max(1);
        while drained < limit {
            if !self.poll_one_frame()? {
                break;
            }
            drained += 1;
        }
        self.device.flush_tx();
        self.device.flush_rx();
        self.tcp_retransmit_tick();
        Ok(drained)
    }

    fn is_ipv6_dst_for_us(&self, dst: Ipv6Addr) -> bool {
        if self.is_local_ipv6(dst)
            || dst == Ipv6Addr::ALL_NODES_MULTICAST
            || dst == self.ipv6_link_local.solicited_node_multicast()
        {
            return true;
        }
        if let Some(g) = self.ipv6_global
            && dst == g.solicited_node_multicast()
        {
            return true;
        }
        false
    }

    fn poll_one_frame(&mut self) -> Result<bool, i64> {
        let mut buf = core::mem::take(&mut self.rx_scratch);
        if buf.len() < RX_SCRATCH_LEN {
            buf.resize(RX_SCRATCH_LEN, 0);
        }
        let res = self.poll_one_frame_with_buf(&mut buf);
        self.rx_scratch = buf;
        res
    }

    fn poll_one_frame_with_buf(&mut self, buf: &mut [u8]) -> Result<bool, i64> {
        let len = if let Some(lo_frame) = self.loopback_rx.pop_front() {
            let n = lo_frame.len().min(RX_SCRATCH_LEN);
            buf[..n].copy_from_slice(&lo_frame[..n]);
            n
        } else {
            let Some(n) = self.device.recv_frame(buf)? else {
                return Ok(false);
            };
            n
        };
        let frame = &buf[..len];
        let Some((eth, eth_payload)) = EthHeader::parse(frame) else {
            return Ok(true);
        };

        let our_mac = self.mac();
        let is_ipv6_mcast_mac = eth.dst[0] == 0x33 && eth.dst[1] == 0x33;
        if eth.dst != our_mac && eth.dst != MAC_BROADCAST && !is_ipv6_mcast_mac {
            return Ok(true);
        }

        match eth.ethertype {
            ETH_ARP => {
                if let Some(arp) = ArpPacket::parse(eth_payload) {
                    let valid_sender = arp.spa != Ipv4Addr::UNSPECIFIED
                        && arp.spa != self.config.ip
                        && arp.sha != [0; 6]
                        && (arp.sha[0] & 1) == 0;
                    if valid_sender && arp.tpa == self.config.ip {
                        if arp.oper == ARP_OP_REQUEST {
                            self.arp_insert(arp.spa, arp.sha);
                            let reply = ArpPacket {
                                oper: ARP_OP_REPLY,
                                sha: our_mac,
                                spa: self.config.ip,
                                tha: arp.sha,
                                tpa: arp.spa,
                            };
                            let reply_frame =
                                encode_eth(arp.sha, our_mac, ETH_ARP, &reply.encode());
                            let _ = self.device.send_frame(&reply_frame);
                        } else if arp.oper == ARP_OP_REPLY {
                            if let Some(pos) =
                                self.arp_pending.iter().position(|&ip| ip == arp.spa)
                            {
                                self.arp_pending.remove(pos);
                                self.arp_insert(arp.spa, arp.sha);
                            }
                        }
                    }
                }
            }
            ETH_IPV4 => {
                if let Some((ip, ip_payload)) = parse_ipv4(eth_payload) {
                    // Reject IPv4 fragments (More-Fragments flag `0x2000` or non-zero 13-bit
                    // fragment offset `0x1FFF`); fragment reassembly is intentionally unsupported.
                    if (ip.flags_frag & 0x3FFF) != 0 {
                        return Ok(true);
                    }
                    let is_unicast_dhcp_reply = eth.dst == our_mac
                        && ip.protocol == IP_PROTO_UDP
                        && ip_payload.len() >= 4
                        && u16::from_be_bytes([ip_payload[2], ip_payload[3]])
                            == crate::dhcp::DHCP_CLIENT_PORT;
                    if ip.dst == self.config.ip
                        || ip.dst == Ipv4Addr::LOCALHOST
                        || ip.dst == Ipv4Addr::BROADCAST
                        || is_unicast_dhcp_reply
                    {
                        match ip.protocol {
                            IP_PROTO_ICMP => {
                                if let Some((icmp, icmp_payload)) = parse_icmp_echo(ip_payload) {
                                    if icmp.icmp_type == ICMP_ECHO_REQUEST {
                                        let reply = encode_icmp_echo(
                                            ICMP_ECHO_REPLY,
                                            icmp.id,
                                            icmp.seq,
                                            icmp_payload,
                                        );
                                        let _ = self.send_ipv4_frame(
                                            eth.src,
                                            ip.src,
                                            IP_PROTO_ICMP,
                                            &reply,
                                        );
                                    } else if icmp.icmp_type == ICMP_ECHO_REPLY {
                                        if self.icmp_replies.len() >= MAX_ICMP_REPLIES {
                                            self.icmp_replies.pop_front();
                                        }
                                        self.icmp_replies.push_back((ip.src, icmp.id, icmp.seq));
                                    }
                                }
                            }
                            IP_PROTO_UDP => {
                                if let Some((udp, udp_payload)) =
                                    parse_udp(ip.src, ip.dst, ip_payload)
                                {
                                    if self.udp_inbox.len() >= MAX_UDP_INBOX {
                                        self.udp_inbox.pop_front();
                                    }
                                    self.udp_inbox.push_back(UdpDatagram {
                                        dst_port: udp.dst_port,
                                        src_ip: IpAddr::V4(ip.src.0),
                                        src_port: udp.src_port,
                                        payload: udp_payload.to_vec(),
                                    });
                                }
                            }
                            IP_PROTO_TCP => {
                                if let Some((tcp, tcp_payload)) =
                                    parse_tcp(ip.src, ip.dst, ip_payload)
                                {
                                    self.handle_tcp_segment_ip(
                                        eth.src,
                                        IpAddr::V4(ip.src.0),
                                        tcp,
                                        tcp_payload,
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            ETHERTYPE_IPV6 => {
                if let Some((ip6, ip6_payload)) = parse_ipv6(eth_payload) {
                    if self.is_ipv6_dst_for_us(ip6.dst) {
                        match ip6.next_header {
                            IPV6_NEXT_ICMPV6 => {
                                self.handle_icmpv6(eth.src, ip6, ip6_payload);
                            }
                            IPV6_NEXT_UDP => {
                                if let Some((udp, udp_payload)) =
                                    parse_udp_v6(ip6.src, ip6.dst, ip6_payload)
                                {
                                    if self.udp_inbox.len() >= MAX_UDP_INBOX {
                                        self.udp_inbox.pop_front();
                                    }
                                    self.udp_inbox.push_back(UdpDatagram {
                                        dst_port: udp.dst_port,
                                        src_ip: IpAddr::V6(ip6.src.0),
                                        src_port: udp.src_port,
                                        payload: udp_payload.to_vec(),
                                    });
                                }
                            }
                            IPV6_NEXT_TCP => {
                                if let Some((tcp, tcp_payload)) =
                                    parse_tcp_v6(ip6.src, ip6.dst, ip6_payload)
                                {
                                    self.handle_tcp_segment_ip(
                                        eth.src,
                                        IpAddr::V6(ip6.src.0),
                                        tcp,
                                        tcp_payload,
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }

        Ok(true)
    }

    fn handle_icmpv6(&mut self, src_mac: [u8; 6], ip6: Ipv6Header, payload: &[u8]) {
        let Some(&icmp_type) = payload.first() else {
            return;
        };
        let our_mac = self.mac();

        match icmp_type {
            ICMPV6_ECHO_REQUEST => {
                if let Some((echo, body)) = parse_icmpv6_echo(ip6.src, ip6.dst, payload) {
                    let reply_src = if ip6.dst.is_multicast() {
                        self.select_ipv6_src(ip6.src)
                    } else {
                        ip6.dst
                    };
                    let reply = encode_icmpv6_echo(
                        reply_src,
                        ip6.src,
                        ICMPV6_ECHO_REPLY,
                        echo.id,
                        echo.seq,
                        body,
                    );
                    let _ = self.send_ipv6_frame_from(
                        src_mac,
                        reply_src,
                        ip6.src,
                        IPV6_NEXT_ICMPV6,
                        64,
                        &reply,
                    );
                }
            }
            ICMPV6_ECHO_REPLY => {
                if let Some((echo, _)) = parse_icmpv6_echo(ip6.src, ip6.dst, payload) {
                    if self.icmpv6_replies.len() >= MAX_ICMP_REPLIES {
                        self.icmpv6_replies.pop_front();
                    }
                    self.icmpv6_replies.push_back((ip6.src, echo.id, echo.seq));
                }
            }
            ICMPV6_NEIGHBOR_SOLICITATION => {
                // RFC 4861 §7.1.1: Hop Limit MUST be 255.
                if ip6.hop_limit != 255 {
                    return;
                }
                if let Some(ns) = parse_neighbor_solicitation(ip6.src, ip6.dst, payload) {
                    let target_is_ours = ns.target == self.ipv6_link_local
                        || self.ipv6_global == Some(ns.target);
                    if target_is_ours {
                        if !ip6.src.is_unspecified() {
                            if let Some(mac) = ns.source_mac {
                                self.ndp_insert(ip6.src, mac);
                            }
                        }
                        let (reply_dst_ip, reply_dst_mac, solicited) = if ip6.src.is_unspecified() {
                            (
                                Ipv6Addr::ALL_NODES_MULTICAST,
                                Ipv6Addr::ALL_NODES_MULTICAST.multicast_mac(),
                                false,
                            )
                        } else {
                            (ip6.src, ns.source_mac.unwrap_or(src_mac), true)
                        };
                        let na = NeighborAdvertisement {
                            router: false,
                            solicited,
                            override_flag: true,
                            target: ns.target,
                            target_mac: Some(our_mac),
                        };
                        let na_bytes = encode_neighbor_advertisement(ns.target, reply_dst_ip, &na);
                        let _ = self.send_ipv6_frame_from(
                            reply_dst_mac,
                            ns.target,
                            reply_dst_ip,
                            IPV6_NEXT_ICMPV6,
                            255,
                            &na_bytes,
                        );
                    }
                }
            }
            ICMPV6_NEIGHBOR_ADVERTISEMENT => {
                // RFC 4861 §7.1.2: Hop Limit MUST be 255.
                if ip6.hop_limit != 255 {
                    return;
                }
                if let Some(na) = parse_neighbor_advertisement(ip6.src, ip6.dst, payload) {
                    if let Some(mac) = na.target_mac {
                        if let Some(pos) = self.ndp_pending.iter().position(|&ip| ip == na.target) {
                            self.ndp_pending.remove(pos);
                            self.ndp_insert(na.target, mac);
                        } else if na.override_flag && self.ndp_lookup(na.target).is_some() {
                            self.ndp_insert(na.target, mac);
                        }
                    }
                }
            }
            ICMPV6_ROUTER_ADVERTISEMENT => {
                // RFC 4861 §6.1.2: Hop Limit MUST be 255 and source must be link-local.
                if ip6.hop_limit != 255 || !ip6.src.is_link_local() {
                    return;
                }
                if let Some(ra) = parse_router_advertisement(ip6.src, ip6.dst, payload) {
                    let router_mac = ra.source_mac.unwrap_or(src_mac);
                    if ra.router_lifetime > 0 && router_mac != [0; 6] && (router_mac[0] & 1) == 0 {
                        self.ndp_insert(ip6.src, router_mac);
                        self.ipv6_router = Some((ip6.src, router_mac));
                    }
                    if let Some(pi) = ra.prefix_info
                        && pi.autonomous
                        && pi.prefix_len == 64
                        && pi.valid_lifetime > 0
                        && self.ipv6_global.is_none()
                    {
                        let mut pfx = [0u8; 8];
                        pfx.copy_from_slice(&pi.prefix.0[..8]);
                        let slaac = Ipv6Addr::from_prefix_eui64(pfx, our_mac);
                        self.set_ipv6_global(Some(slaac));
                    }
                }
            }
            _ => {}
        }
    }
}
