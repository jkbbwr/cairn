//! Userspace Ethernet / ARP / IPv4 / ICMP / UDP / TCP network stack (`NetStack`).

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

use crate::proto::{
    ARP_OP_REPLY, ARP_OP_REQUEST, ArpPacket, ETH_ARP, ETH_HEADER_LEN, ETH_IPV4, EthHeader,
    ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, IPV4_HEADER_LEN,
    Ipv4Addr, MAC_BROADCAST, NetConfig, checksum16, encode_eth, encode_icmp_echo, parse_icmp_echo,
    parse_ipv4, parse_tcp, parse_udp,
};
use crate::virtio_net::NetDevice;

pub use tcp::{TCP_MAX_RX_WINDOW, TcpState};

use tcp::TcpConn;
use udp_dns::UdpDatagram;

const RX_SCRATCH_LEN: usize = 2048;
const MAX_LOOPBACK_FRAMES: usize = 128;
const MAX_UDP_INBOX: usize = 64;
const MAX_ICMP_REPLIES: usize = 32;
const MAX_ARP_ENTRIES: usize = 64;
const MAX_ARP_PENDING: usize = 16;
const DEFAULT_ARP_POLLS: usize = 1024;
/// Default wall-clock baseline (`2026-01-01T00:00:00Z`) used by [`NetStack::https_get`]
/// when callers have not explicitly configured wall-clock time via [`NetStack::set_wall_clock_unix_secs`].
const DEFAULT_WALL_CLOCK_UNIX_SECS: u64 = 1_767_225_600;

static GLOBAL_ISN_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Complete zero-dependency userspace TCP/IP stack driven over any [`NetDevice`].
pub struct NetStack<D: NetDevice> {
    device: D,
    config: NetConfig,
    arp_table: VecDeque<(Ipv4Addr, [u8; 6])>,
    arp_pending: VecDeque<Ipv4Addr>,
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
    udp_inbox: VecDeque<UdpDatagram>,
    loopback_rx: VecDeque<Vec<u8>>,
    tcp_listeners: Vec<u16>,
    tcp_conns: Vec<Option<TcpConn>>,
    tcp_index: BTreeMap<(u16, u32, u16), usize>,
    tcp_free_slots: Vec<usize>,
    tcp_accept_queue: VecDeque<(u16, usize)>,
    tcp_rx_ready: [u64; 16],
    tcp_readiness_dirty: bool,
}

impl<D: NetDevice> NetStack<D> {
    /// Creates a new [`NetStack`] bound to `device` and `config`.
    pub fn new(device: D, config: NetConfig) -> Self {
        let mac = device.mac();
        let global_seq = GLOBAL_ISN_COUNTER.fetch_add(1, Ordering::Relaxed);
        let stack_addr = (&config as *const NetConfig) as usize as u64;

        let mut h = Sha256::new();
        h.update(b"cairn-tcp-isn-secret-v1");
        h.update(&mac);
        h.update(&config.ip.0);
        h.update(&config.mask.0);
        h.update(&config.gateway.0);
        h.update(&global_seq.to_le_bytes());
        h.update(&stack_addr.to_le_bytes());
        let isn_secret = h.finalize();

        Self {
            device,
            config,
            arp_table: VecDeque::new(),
            arp_pending: VecDeque::new(),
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
            udp_inbox: VecDeque::new(),
            loopback_rx: VecDeque::new(),
            tcp_listeners: Vec::new(),
            tcp_conns: Vec::new(),
            tcp_index: BTreeMap::new(),
            tcp_free_slots: Vec::new(),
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

    fn next_isn(&mut self, local_port: u16, remote_ip: Ipv4Addr, remote_port: u16) -> u32 {
        self.isn_counter = self.isn_counter.wrapping_add(1);
        let global_seq = GLOBAL_ISN_COUNTER.fetch_add(1, Ordering::Relaxed);

        let mut h = Sha256::new();
        h.update(b"cairn-tcp-isn-rfc6528");
        h.update(&self.isn_secret);
        h.update(&self.config.ip.0);
        h.update(&local_port.to_be_bytes());
        h.update(&remote_ip.0);
        h.update(&remote_port.to_be_bytes());
        h.update(&self.isn_counter.to_le_bytes());
        h.update(&self.poll_ticks.to_le_bytes());
        h.update(&self.wall_clock_unix_secs.to_le_bytes());
        h.update(&global_seq.to_le_bytes());
        let digest = h.finalize();
        u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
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
        let xid = self.next_isn(
            crate::dhcp::DHCP_CLIENT_PORT,
            Ipv4Addr::BROADCAST,
            crate::dhcp::DHCP_SERVER_PORT,
        );
        if xid == 0 { 0xCA1A_2131 } else { xid }
    }

    #[inline]
    pub(super) fn is_local_loopback(&self, dst_ip: Ipv4Addr) -> bool {
        dst_ip == Ipv4Addr::LOCALHOST || dst_ip == self.config.ip
    }

    #[inline]
    pub(super) fn transmit_frame_staged(
        &mut self,
        dst_ip: Ipv4Addr,
        frame: &[u8],
    ) -> Result<(), i64> {
        if self.is_local_loopback(dst_ip) {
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
    pub(super) fn transmit_frame_csum(
        &mut self,
        dst_ip: Ipv4Addr,
        frame: &[u8],
        csum_start: u16,
        csum_offset: u16,
        staged: bool,
    ) -> Result<(), i64> {
        if self.is_local_loopback(dst_ip) {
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
    pub(super) fn transmit_frame(&mut self, dst_ip: Ipv4Addr, frame: &[u8]) -> Result<(), i64> {
        if self.is_local_loopback(dst_ip) {
            if self.loopback_rx.len() >= MAX_LOOPBACK_FRAMES {
                self.loopback_rx.pop_front();
            }
            self.loopback_rx.push_back(frame.to_vec());
            Ok(())
        } else {
            self.device.send_frame(frame)
        }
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

    /// Polls the underlying [`NetDevice`] (and local loopback queue) for a single incoming
    /// Ethernet frame and processes ARP, IPv4, ICMP, UDP, TCP state transitions, and TCP
    /// retransmission timers.
    ///
    /// Returns `Ok(true)` if a frame was received and processed, or `Ok(false)` if idle.
    pub fn poll_once(&mut self) -> Result<bool, i64> {
        self.poll_ticks = self.poll_ticks.wrapping_add(1);
        let got = self.poll_one_frame()?;
        self.device.flush_rx();
        self.tcp_retransmit_tick();
        Ok(got)
    }

    /// Drains up to `max_frames` queued incoming Ethernet frames (local loopback + NIC RX
    /// ring) in a single burst, flushing RX refills and TCP retransmission timers once at the end.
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
        self.device.flush_rx();
        self.tcp_retransmit_tick();
        Ok(drained)
    }

    fn poll_one_frame(&mut self) -> Result<bool, i64> {
        let mut buf = [0u8; RX_SCRATCH_LEN];
        let len = if let Some(lo_frame) = self.loopback_rx.pop_front() {
            let n = lo_frame.len().min(RX_SCRATCH_LEN);
            buf[..n].copy_from_slice(&lo_frame[..n]);
            n
        } else {
            let Some(n) = self.device.recv_frame(&mut buf)? else {
                return Ok(false);
            };
            n
        };
        let frame = &buf[..len];
        let Some((eth, eth_payload)) = EthHeader::parse(frame) else {
            return Ok(true);
        };

        let our_mac = self.mac();
        if eth.dst != our_mac && eth.dst != MAC_BROADCAST {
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
                                        src_ip: ip.src,
                                        src_port: udp.src_port,
                                        payload: udp_payload.to_vec(),
                                    });
                                }
                            }
                            IP_PROTO_TCP => {
                                if let Some((tcp, tcp_payload)) =
                                    parse_tcp(ip.src, ip.dst, ip_payload)
                                {
                                    self.handle_tcp_segment(eth.src, ip.src, tcp, tcp_payload);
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
}
