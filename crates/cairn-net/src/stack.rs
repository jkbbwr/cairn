//! Userspace Ethernet / ARP / IPv4 / ICMP / UDP / TCP network stack (`NetStack`).

use alloc::collections::VecDeque;
use alloc::format;
use alloc::vec::Vec;

use cairn_abi::errno;

use crate::proto::{
    ARP_OP_REPLY, ARP_OP_REQUEST, ArpPacket, ETH_ARP, ETH_IPV4, EthHeader, ICMP_ECHO_REPLY,
    ICMP_ECHO_REQUEST, IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, Ipv4Addr, MAC_BROADCAST,
    NetConfig, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, encode_eth, encode_icmp_echo,
    encode_ipv4, encode_tcp, encode_udp, parse_icmp_echo, parse_ipv4, parse_tcp, parse_udp,
};
use crate::virtio_net::NetDevice;

const RX_SCRATCH_LEN: usize = 2048;
const MAX_UDP_INBOX: usize = 64;
const MAX_ICMP_REPLIES: usize = 32;
const DEFAULT_ARP_POLLS: usize = 1024;
const TCP_WINDOW_SIZE: u16 = 16384;
const TCP_MSS: usize = 1460;

/// TCP connection lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpState {
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    LastAck,
    Closed,
}

struct TcpControlReply {
    dst_mac: [u8; 6],
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
}

struct TcpConn {
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
    remote_mac: [u8; 6],
    state: TcpState,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    rx_buf: VecDeque<u8>,
    accepted: bool,
}

struct UdpDatagram {
    dst_port: u16,
    src_ip: Ipv4Addr,
    src_port: u16,
    payload: Vec<u8>,
}

/// Complete zero-dependency userspace TCP/IP stack driven over any [`NetDevice`].
pub struct NetStack<D: NetDevice> {
    device: D,
    config: NetConfig,
    arp_table: Vec<(Ipv4Addr, [u8; 6])>,
    ephemeral_port: u16,
    ip_id: u16,
    icmp_id: u16,
    dns_id: u16,
    isn_counter: u32,
    icmp_replies: VecDeque<(Ipv4Addr, u16, u16)>,
    udp_inbox: VecDeque<UdpDatagram>,
    tcp_listeners: Vec<u16>,
    tcp_conns: Vec<Option<TcpConn>>,
}

impl<D: NetDevice> NetStack<D> {
    /// Creates a new [`NetStack`] bound to `device` and `config`.
    pub fn new(device: D, config: NetConfig) -> Self {
        let mac = device.mac();
        let isn_seed = u32::from_be_bytes([mac[2], mac[3], mac[4], mac[5]]) ^ 0x1020_3040;
        Self {
            device,
            config,
            arp_table: Vec::new(),
            ephemeral_port: 49152,
            ip_id: 1,
            icmp_id: 0xCA1A,
            dns_id: 0x5301,
            isn_counter: isn_seed,
            icmp_replies: VecDeque::new(),
            udp_inbox: VecDeque::new(),
            tcp_listeners: Vec::new(),
            tcp_conns: Vec::new(),
        }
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

    fn next_isn(&mut self) -> u32 {
        self.isn_counter = self.isn_counter.wrapping_add(0x0001_0001);
        self.isn_counter
    }

    fn next_dns_id(&mut self) -> u16 {
        let id = self.dns_id;
        self.dns_id = self.dns_id.wrapping_add(1);
        if self.dns_id == 0 {
            self.dns_id = 1;
        }
        id
    }

    /// Looks up a cached MAC address for `ip` in the ARP table.
    pub fn arp_lookup(&self, ip: Ipv4Addr) -> Option<[u8; 6]> {
        self.arp_table
            .iter()
            .find(|(entry_ip, _)| *entry_ip == ip)
            .map(|(_, mac)| *mac)
    }

    /// Inserts or updates an `(ip, mac)` entry in the ARP table.
    pub fn arp_insert(&mut self, ip: Ipv4Addr, mac: [u8; 6]) {
        if ip == Ipv4Addr::UNSPECIFIED {
            return;
        }
        if let Some((_, existing)) = self.arp_table.iter_mut().find(|(k, _)| *k == ip) {
            *existing = mac;
        } else {
            self.arp_table.push((ip, mac));
        }
    }

    fn send_ipv4_frame(
        &mut self,
        dst_mac: [u8; 6],
        dst_ip: Ipv4Addr,
        protocol: u8,
        payload: &[u8],
    ) -> Result<(), i64> {
        let id = self.next_ip_id();
        let ip_pkt = encode_ipv4(self.config.ip, dst_ip, protocol, id, payload);
        let frame = encode_eth(dst_mac, self.mac(), ETH_IPV4, &ip_pkt);
        self.device.send_frame(&frame)
    }

    fn send_arp_request(&mut self, target_ip: Ipv4Addr) -> Result<(), i64> {
        let arp = ArpPacket {
            oper: ARP_OP_REQUEST,
            sha: self.mac(),
            spa: self.config.ip,
            tha: [0; 6],
            tpa: target_ip,
        };
        let frame = encode_eth(MAC_BROADCAST, self.mac(), ETH_ARP, &arp.encode());
        self.device.send_frame(&frame)
    }

    #[allow(clippy::too_many_arguments)]
    fn send_tcp_segment(
        &mut self,
        dst_mac: [u8; 6],
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Result<(), i64> {
        let seg = encode_tcp(
            self.config.ip,
            dst_ip,
            src_port,
            dst_port,
            seq,
            ack,
            flags,
            TCP_WINDOW_SIZE,
            payload,
        );
        self.send_ipv4_frame(dst_mac, dst_ip, IP_PROTO_TCP, &seg)
    }

    /// Polls the underlying [`NetDevice`] for a single incoming Ethernet frame and
    /// processes ARP, IPv4, ICMP, UDP, and TCP state transitions.
    ///
    /// Returns `Ok(true)` if a frame was received and processed, or `Ok(false)` if idle.
    pub fn poll_once(&mut self) -> Result<bool, i64> {
        let mut buf = [0u8; RX_SCRATCH_LEN];
        let Some(len) = self.device.recv_frame(&mut buf)? else {
            return Ok(false);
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
                    self.arp_insert(arp.spa, arp.sha);
                    if arp.oper == ARP_OP_REQUEST && arp.tpa == self.config.ip {
                        let reply = ArpPacket {
                            oper: ARP_OP_REPLY,
                            sha: our_mac,
                            spa: self.config.ip,
                            tha: arp.sha,
                            tpa: arp.spa,
                        };
                        let reply_frame = encode_eth(arp.sha, our_mac, ETH_ARP, &reply.encode());
                        let _ = self.device.send_frame(&reply_frame);
                    }
                }
            }
            ETH_IPV4 => {
                let Some((ip, ip_payload)) = parse_ipv4(eth_payload) else {
                    return Ok(true);
                };
                if self.config.ip.same_subnet(ip.src, self.config.mask) {
                    self.arp_insert(ip.src, eth.src);
                }
                if ip.dst != self.config.ip && ip.dst != Ipv4Addr::BROADCAST {
                    return Ok(true);
                }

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
                        if let Some((udp, udp_payload)) = parse_udp(ip.src, ip.dst, ip_payload) {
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
                        if let Some((tcp, tcp_payload)) = parse_tcp(ip.src, ip.dst, ip_payload) {
                            self.handle_tcp_segment(eth.src, ip.src, tcp, tcp_payload);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }

        Ok(true)
    }

    fn alloc_tcp_slot(&mut self, conn: TcpConn) -> usize {
        if let Some((idx, slot)) = self
            .tcp_conns
            .iter_mut()
            .enumerate()
            .find(|(_, s)| s.is_none())
        {
            *slot = Some(conn);
            idx
        } else {
            let idx = self.tcp_conns.len();
            self.tcp_conns.push(Some(conn));
            idx
        }
    }

    fn handle_tcp_segment(
        &mut self,
        src_mac: [u8; 6],
        src_ip: Ipv4Addr,
        tcp: crate::proto::TcpHeader,
        payload: &[u8],
    ) {
        // Find an existing matching 4-tuple connection.
        let matching_id = self.tcp_conns.iter().enumerate().find_map(|(id, slot)| {
            let c = slot.as_ref()?;
            if c.state != TcpState::Closed
                && c.local_port == tcp.dst_port
                && c.remote_ip == src_ip
                && c.remote_port == tcp.src_port
            {
                Some(id)
            } else {
                None
            }
        });

        let Some(conn_id) = matching_id else {
            // Check for an incoming passive SYN on a listening port.
            if (tcp.flags & TCP_SYN) != 0
                && (tcp.flags & TCP_ACK) == 0
                && self.tcp_listeners.contains(&tcp.dst_port)
            {
                let isn = self.next_isn();
                let rcv_nxt = tcp.seq.wrapping_add(1);
                let conn = TcpConn {
                    local_port: tcp.dst_port,
                    remote_ip: src_ip,
                    remote_port: tcp.src_port,
                    remote_mac: src_mac,
                    state: TcpState::SynReceived,
                    snd_una: isn,
                    snd_nxt: isn.wrapping_add(1),
                    rcv_nxt,
                    rx_buf: VecDeque::new(),
                    accepted: false,
                };
                self.alloc_tcp_slot(conn);
                let _ = self.send_tcp_segment(
                    src_mac,
                    src_ip,
                    tcp.dst_port,
                    tcp.src_port,
                    isn,
                    rcv_nxt,
                    TCP_SYN | TCP_ACK,
                    &[],
                );
            }
            return;
        };

        let mut reply: Option<TcpControlReply> = None;

        if let Some(conn) = self.tcp_conns[conn_id].as_mut() {
            conn.remote_mac = src_mac;

            if (tcp.flags & TCP_RST) != 0 {
                conn.state = TcpState::Closed;
                return;
            }

            // Advance snd_una if peer acknowledged new sequence numbers.
            if (tcp.flags & TCP_ACK) != 0 {
                let ack_diff = tcp.ack.wrapping_sub(conn.snd_una) as i32;
                let max_diff = conn.snd_nxt.wrapping_sub(conn.snd_una) as i32;
                if ack_diff > 0 && ack_diff <= max_diff {
                    conn.snd_una = tcp.ack;
                }
            }

            match conn.state {
                TcpState::SynSent => {
                    if (tcp.flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)
                        && tcp.ack == conn.snd_nxt
                    {
                        conn.snd_una = tcp.ack;
                        conn.rcv_nxt = tcp.seq.wrapping_add(1);
                        conn.state = TcpState::Established;
                        reply = Some(TcpControlReply {
                            dst_mac: conn.remote_mac,
                            dst_ip: conn.remote_ip,
                            src_port: conn.local_port,
                            dst_port: conn.remote_port,
                            seq: conn.snd_nxt,
                            ack: conn.rcv_nxt,
                            flags: TCP_ACK,
                        });
                    }
                }
                TcpState::SynReceived => {
                    if (tcp.flags & TCP_ACK) != 0 && tcp.ack == conn.snd_nxt {
                        conn.state = TcpState::Established;
                        // Fall through to handle any piggybacked payload.
                        if !payload.is_empty() && tcp.seq == conn.rcv_nxt {
                            conn.rx_buf.extend(payload.iter().copied());
                            conn.rcv_nxt = conn.rcv_nxt.wrapping_add(payload.len() as u32);
                            reply = Some(TcpControlReply {
                                dst_mac: conn.remote_mac,
                                dst_ip: conn.remote_ip,
                                src_port: conn.local_port,
                                dst_port: conn.remote_port,
                                seq: conn.snd_nxt,
                                ack: conn.rcv_nxt,
                                flags: TCP_ACK,
                            });
                        }
                    }
                }
                TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2 => {
                    let mut need_ack = false;

                    if !payload.is_empty() {
                        let overlap = conn.rcv_nxt.wrapping_sub(tcp.seq) as i32;
                        if overlap >= 0 && (overlap as usize) < payload.len() {
                            let fresh = &payload[overlap as usize..];
                            conn.rx_buf.extend(fresh.iter().copied());
                            conn.rcv_nxt = conn.rcv_nxt.wrapping_add(fresh.len() as u32);
                            need_ack = true;
                        } else if overlap >= payload.len() as i32 {
                            // Duplicate segment; re-ACK our current rcv_nxt.
                            need_ack = true;
                        }
                    }

                    if conn.state == TcpState::FinWait1
                        && (tcp.flags & TCP_ACK) != 0
                        && conn.snd_una == conn.snd_nxt
                    {
                        conn.state = TcpState::FinWait2;
                    }

                    if (tcp.flags & TCP_FIN) != 0 {
                        let fin_seq = tcp.seq.wrapping_add(payload.len() as u32);
                        if fin_seq == conn.rcv_nxt {
                            conn.rcv_nxt = conn.rcv_nxt.wrapping_add(1);
                            need_ack = true;
                            conn.state = match conn.state {
                                TcpState::Established => TcpState::CloseWait,
                                TcpState::FinWait1 => {
                                    if conn.snd_una == conn.snd_nxt {
                                        TcpState::Closed
                                    } else {
                                        TcpState::LastAck
                                    }
                                }
                                TcpState::FinWait2 => TcpState::Closed,
                                other => other,
                            };
                        }
                    }

                    if need_ack {
                        reply = Some(TcpControlReply {
                            dst_mac: conn.remote_mac,
                            dst_ip: conn.remote_ip,
                            src_port: conn.local_port,
                            dst_port: conn.remote_port,
                            seq: conn.snd_nxt,
                            ack: conn.rcv_nxt,
                            flags: TCP_ACK,
                        });
                    }
                }
                TcpState::LastAck => {
                    if (tcp.flags & TCP_ACK) != 0 && conn.snd_una == conn.snd_nxt {
                        conn.state = TcpState::Closed;
                    }
                }
                TcpState::CloseWait | TcpState::Closed => {}
            }
        }

        if let Some(r) = reply {
            let _ = self.send_tcp_segment(
                r.dst_mac,
                r.dst_ip,
                r.src_port,
                r.dst_port,
                r.seq,
                r.ack,
                r.flags,
                &[],
            );
        }
    }

    /// Resolves the next-hop Ethernet MAC address for `target_ip` (direct if on-subnet,
    /// otherwise `config.gateway`), sending ARP requests and polling up to `max_polls`.
    pub fn resolve_arp(
        &mut self,
        target_ip: Ipv4Addr,
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<[u8; 6], i64> {
        if target_ip == Ipv4Addr::BROADCAST {
            return Ok(MAC_BROADCAST);
        }
        let next_hop = self.config.next_hop(target_ip);
        if let Some(mac) = self.arp_lookup(next_hop) {
            return Ok(mac);
        }

        self.send_arp_request(next_hop)?;
        let retry_interval = (max_polls / 4).max(16);

        for attempt in 0..max_polls {
            let _ = self.poll_once()?;
            if let Some(mac) = self.arp_lookup(next_hop) {
                return Ok(mac);
            }
            if attempt > 0 && attempt % retry_interval == 0 {
                let _ = self.send_arp_request(next_hop);
            }
            yield_fn();
        }

        Err(errno::ERR_TIMEOUT)
    }

    /// Sends an ICMP Echo Request (`seq`) to `dst` and waits for the matching Echo Reply.
    /// Returns `Ok(seq)` on success.
    pub fn ping(
        &mut self,
        dst: Ipv4Addr,
        seq: u16,
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<u16, i64> {
        let dst_mac = self.resolve_arp(dst, max_polls, &mut yield_fn)?;
        let id = self.icmp_id;
        let payload = b"cairn-ping";
        let icmp = encode_icmp_echo(ICMP_ECHO_REQUEST, id, seq, payload);
        self.send_ipv4_frame(dst_mac, dst, IP_PROTO_ICMP, &icmp)?;

        for _ in 0..max_polls {
            let _ = self.poll_once()?;
            if let Some(pos) = self
                .icmp_replies
                .iter()
                .position(|&(src, r_id, r_seq)| src == dst && r_id == id && r_seq == seq)
            {
                self.icmp_replies.remove(pos);
                return Ok(seq);
            }
            yield_fn();
        }

        Err(errno::ERR_TIMEOUT)
    }

    /// Sends a UDP datagram from `src_port` to `(dst_ip, dst_port)`.
    pub fn udp_send(
        &mut self,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        src_port: u16,
        payload: &[u8],
        mut yield_fn: impl FnMut(),
    ) -> Result<(), i64> {
        let dst_mac = self.resolve_arp(dst_ip, DEFAULT_ARP_POLLS, &mut yield_fn)?;
        let udp = encode_udp(self.config.ip, dst_ip, src_port, dst_port, payload);
        self.send_ipv4_frame(dst_mac, dst_ip, IP_PROTO_UDP, &udp)
    }

    /// Pops the next received UDP datagram addressed to `port`, returning
    /// `(src_ip, src_port, payload)`.
    pub fn udp_recv(&mut self, port: u16) -> Option<(Ipv4Addr, u16, Vec<u8>)> {
        let pos = self.udp_inbox.iter().position(|d| d.dst_port == port)?;
        let dgram = self.udp_inbox.remove(pos)?;
        Some((dgram.src_ip, dgram.src_port, dgram.payload))
    }

    /// Registers `port` to passively accept incoming TCP connections.
    pub fn tcp_listen(&mut self, port: u16) {
        if !self.tcp_listeners.contains(&port) {
            self.tcp_listeners.push(port);
        }
    }

    /// Accepts an established incoming TCP connection on `port`, returning its `conn_id`.
    pub fn tcp_accept(&mut self, port: u16) -> Option<usize> {
        for (id, slot) in self.tcp_conns.iter_mut().enumerate() {
            if let Some(conn) = slot.as_mut()
                && !conn.accepted
                && conn.local_port == port
                && matches!(conn.state, TcpState::Established | TcpState::CloseWait)
            {
                conn.accepted = true;
                return Some(id);
            }
        }
        None
    }

    /// Returns the current [`TcpState`] of `conn_id`, if valid.
    pub fn tcp_state(&self, conn_id: usize) -> Option<TcpState> {
        self.tcp_conns.get(conn_id)?.as_ref().map(|c| c.state)
    }

    /// Returns the remote `(ip, port)` of `conn_id`, if valid.
    pub fn tcp_peer_addr(&self, conn_id: usize) -> Option<(Ipv4Addr, u16)> {
        self.tcp_conns
            .get(conn_id)?
            .as_ref()
            .map(|c| (c.remote_ip, c.remote_port))
    }

    /// Opens an outbound TCP connection via full 3-way handshake (`SYN` -> `SYN|ACK` -> `ACK`),
    /// returning the allocated `conn_id`.
    pub fn tcp_connect(
        &mut self,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<usize, i64> {
        let dst_mac = self.resolve_arp(dst_ip, max_polls, &mut yield_fn)?;
        let local_port = self.alloc_ephemeral_port();
        let isn = self.next_isn();

        let conn_id = self.alloc_tcp_slot(TcpConn {
            local_port,
            remote_ip: dst_ip,
            remote_port: dst_port,
            remote_mac: dst_mac,
            state: TcpState::SynSent,
            snd_una: isn,
            snd_nxt: isn.wrapping_add(1),
            rcv_nxt: 0,
            rx_buf: VecDeque::new(),
            accepted: true,
        });

        self.send_tcp_segment(dst_mac, dst_ip, local_port, dst_port, isn, 0, TCP_SYN, &[])?;

        let retry_interval = (max_polls / 4).max(32);
        for attempt in 0..max_polls {
            let _ = self.poll_once()?;
            match self.tcp_state(conn_id) {
                Some(TcpState::Established) => return Ok(conn_id),
                Some(TcpState::Closed) => {
                    self.tcp_conns[conn_id] = None;
                    return Err(errno::ERR_INVAL);
                }
                _ => {}
            }
            if attempt > 0 && attempt % retry_interval == 0 {
                let _ = self.send_tcp_segment(
                    dst_mac, dst_ip, local_port, dst_port, isn, 0, TCP_SYN, &[],
                );
            }
            yield_fn();
        }

        self.tcp_conns[conn_id] = None;
        Err(errno::ERR_TIMEOUT)
    }

    /// Sends payload bytes over an established TCP connection (`PSH|ACK`), chunking at MSS.
    pub fn tcp_send(&mut self, conn_id: usize, data: &[u8]) -> Result<usize, i64> {
        let (mac, dst_ip, sport, dport, mut seq, ack) = {
            let conn = self
                .tcp_conns
                .get(conn_id)
                .and_then(|s| s.as_ref())
                .ok_or(errno::ERR_INVAL)?;
            if !matches!(conn.state, TcpState::Established | TcpState::CloseWait) {
                return Err(errno::ERR_INVAL);
            }
            (
                conn.remote_mac,
                conn.remote_ip,
                conn.local_port,
                conn.remote_port,
                conn.snd_nxt,
                conn.rcv_nxt,
            )
        };

        if data.is_empty() {
            return Ok(0);
        }

        for chunk in data.chunks(TCP_MSS) {
            self.send_tcp_segment(
                mac,
                dst_ip,
                sport,
                dport,
                seq,
                ack,
                TCP_PSH | TCP_ACK,
                chunk,
            )?;
            seq = seq.wrapping_add(chunk.len() as u32);
        }

        if let Some(conn) = self.tcp_conns[conn_id].as_mut() {
            conn.snd_nxt = seq;
        }
        Ok(data.len())
    }

    /// Receives available bytes on `conn_id`, polling up to `max_polls`.
    /// Returns `Ok(empty)` on clean peer EOF (`CloseWait`/`Closed`), or `Err(ERR_TIMEOUT)`
    /// if the connection remains open with no data arriving within `max_polls`.
    pub fn tcp_recv(
        &mut self,
        conn_id: usize,
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        for _ in 0..=max_polls {
            if let Some(conn) = self.tcp_conns.get_mut(conn_id).and_then(|s| s.as_mut()) {
                if !conn.rx_buf.is_empty() {
                    return Ok(conn.rx_buf.drain(..).collect());
                }
                if matches!(conn.state, TcpState::CloseWait | TcpState::Closed) {
                    return Ok(Vec::new());
                }
            } else {
                return Err(errno::ERR_INVAL);
            }

            let _ = self.poll_once()?;
            if let Some(conn) = self.tcp_conns.get_mut(conn_id).and_then(|s| s.as_mut()) {
                if !conn.rx_buf.is_empty() {
                    return Ok(conn.rx_buf.drain(..).collect());
                }
                if matches!(conn.state, TcpState::CloseWait | TcpState::Closed) {
                    return Ok(Vec::new());
                }
            }
            yield_fn();
        }

        Err(errno::ERR_TIMEOUT)
    }

    /// Initiates a clean TCP `FIN|ACK` close on `conn_id`.
    pub fn tcp_close(&mut self, conn_id: usize) -> Result<(), i64> {
        let send_fin = {
            let conn = self
                .tcp_conns
                .get_mut(conn_id)
                .and_then(|s| s.as_mut())
                .ok_or(errno::ERR_INVAL)?;
            match conn.state {
                TcpState::Established => {
                    let seq = conn.snd_nxt;
                    conn.snd_nxt = conn.snd_nxt.wrapping_add(1);
                    conn.state = TcpState::FinWait1;
                    Some((
                        conn.remote_mac,
                        conn.remote_ip,
                        conn.local_port,
                        conn.remote_port,
                        seq,
                        conn.rcv_nxt,
                    ))
                }
                TcpState::CloseWait => {
                    let seq = conn.snd_nxt;
                    conn.snd_nxt = conn.snd_nxt.wrapping_add(1);
                    conn.state = TcpState::LastAck;
                    Some((
                        conn.remote_mac,
                        conn.remote_ip,
                        conn.local_port,
                        conn.remote_port,
                        seq,
                        conn.rcv_nxt,
                    ))
                }
                TcpState::Closed => None,
                _ => None,
            }
        };

        if let Some((mac, dst_ip, sport, dport, seq, ack)) = send_fin {
            self.send_tcp_segment(mac, dst_ip, sport, dport, seq, ack, TCP_FIN | TCP_ACK, &[])?;
        }
        Ok(())
    }

    /// Receives up to `out.len()` available bytes on `conn_id` into `out`, polling up to
    /// `max_polls`. Leaves any unread buffered bytes queued for subsequent reads.
    ///
    /// Returns `Ok(0)` on clean peer EOF (`CloseWait`/`Closed`), or `Err(ERR_TIMEOUT)`
    /// if the connection remains open with no data arriving within `max_polls`.
    pub fn tcp_recv_into(
        &mut self,
        conn_id: usize,
        out: &mut [u8],
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<usize, i64> {
        if out.is_empty() {
            return Ok(0);
        }
        for _ in 0..=max_polls {
            if let Some(conn) = self.tcp_conns.get_mut(conn_id).and_then(|s| s.as_mut()) {
                if !conn.rx_buf.is_empty() {
                    let take = conn.rx_buf.len().min(out.len());
                    for dst in &mut out[..take] {
                        *dst = conn.rx_buf.pop_front().unwrap_or(0);
                    }
                    return Ok(take);
                }
                if matches!(conn.state, TcpState::CloseWait | TcpState::Closed) {
                    return Ok(0);
                }
            } else {
                return Err(errno::ERR_INVAL);
            }

            let _ = self.poll_once()?;
            if let Some(conn) = self.tcp_conns.get_mut(conn_id).and_then(|s| s.as_mut()) {
                if !conn.rx_buf.is_empty() {
                    let take = conn.rx_buf.len().min(out.len());
                    for dst in &mut out[..take] {
                        *dst = conn.rx_buf.pop_front().unwrap_or(0);
                    }
                    return Ok(take);
                }
                if matches!(conn.state, TcpState::CloseWait | TcpState::Closed) {
                    return Ok(0);
                }
            }
            yield_fn();
        }

        Err(errno::ERR_TIMEOUT)
    }

    /// Resolves `hostname` to an IPv4 address using RFC 1035 DNS over UDP port 53 to
    /// `server` (typically `Ipv4Addr::QEMU_DNS` = `10.0.2.3`).
    ///
    /// Direct dotted-quad IPv4 literals (e.g. `"10.0.2.2"`) are returned immediately
    /// without transmitting any UDP packet.
    pub fn dns_resolve(
        &mut self,
        server: Ipv4Addr,
        hostname: &str,
        max_polls: usize,
        mut delay_fn: impl FnMut(),
    ) -> Result<Ipv4Addr, i64> {
        if let Some(ip) = Ipv4Addr::parse(hostname) {
            return Ok(ip);
        }

        let txid = self.next_dns_id();
        let query = crate::dns::encode_dns_query(txid, hostname)?;
        let local_port = self.alloc_ephemeral_port();

        self.udp_send(server, crate::dns::DNS_PORT, local_port, &query, &mut delay_fn)?;

        let retry_interval = (max_polls / 4).max(32);
        for attempt in 0..max_polls {
            let _ = self.poll_once()?;
            while let Some((src_ip, src_port, payload)) = self.udp_recv(local_port) {
                if src_ip == server && src_port == crate::dns::DNS_PORT && payload.len() >= 2 {
                    let resp_id = u16::from_be_bytes([payload[0], payload[1]]);
                    if resp_id != txid {
                        continue;
                    }
                    let addrs = crate::dns::parse_dns_response(&payload, txid)?;
                    return addrs.first().copied().ok_or(errno::ERR_INVAL);
                }
            }
            if attempt > 0 && attempt % retry_interval == 0 {
                let _ =
                    self.udp_send(server, crate::dns::DNS_PORT, local_port, &query, &mut delay_fn);
            }
            delay_fn();
        }

        Err(errno::ERR_TIMEOUT)
    }

    /// Convenience HTTP/1.0 GET client helper over TCP.
    pub fn http_get(
        &mut self,
        dst_ip: Ipv4Addr,
        port: u16,
        host: &str,
        path: &str,
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        let conn_id = self.tcp_connect(dst_ip, port, max_polls, &mut yield_fn)?;
        let req = format!(
            "GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: CairnOS/0.1\r\n\r\n"
        );
        self.tcp_send(conn_id, req.as_bytes())?;

        let mut response = Vec::new();
        loop {
            match self.tcp_recv(conn_id, max_polls, &mut yield_fn) {
                Ok(chunk) if chunk.is_empty() => break,
                Ok(chunk) => response.extend_from_slice(&chunk),
                Err(errno::ERR_TIMEOUT) if !response.is_empty() => break,
                Err(err) => {
                    let _ = self.tcp_close(conn_id);
                    return Err(err);
                }
            }
        }

        let _ = self.tcp_close(conn_id);
        Ok(response)
    }

    /// Convenience HTTPS (TLS 1.3 `TLS_CHACHA20_POLY1305_SHA256` + `x25519`) GET client
    /// helper over TCP.
    ///
    /// `entropy[0..32]` seeds TLS `ClientHello.random`, and `entropy[32..64]` seeds the
    /// client's ephemeral X25519 secret scalar.
    #[allow(clippy::too_many_arguments)]
    pub fn https_get(
        &mut self,
        dst_ip: Ipv4Addr,
        port: u16,
        host: &str,
        path: &str,
        entropy: [u8; 64],
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<Vec<u8>, i64> {
        let mut client_random = [0u8; 32];
        let mut ephemeral_secret = [0u8; 32];
        client_random.copy_from_slice(&entropy[0..32]);
        ephemeral_secret.copy_from_slice(&entropy[32..64]);

        let conn_id = self.tcp_connect(dst_ip, port, max_polls, &mut yield_fn)?;
        let mut tls = crate::tls::Tls13Client::new(host, client_random, ephemeral_secret);

        let ch = tls.build_client_hello();
        if let Err(e) = self.tcp_send(conn_id, &ch) {
            let _ = self.tcp_close(conn_id);
            return Err(e);
        }

        while !tls.is_established() {
            let chunk = match self.tcp_recv(conn_id, max_polls, &mut yield_fn) {
                Ok(c) if !c.is_empty() => c,
                Ok(_) => {
                    let _ = self.tcp_close(conn_id);
                    return Err(errno::ERR_INVAL);
                }
                Err(e) => {
                    let _ = self.tcp_close(conn_id);
                    return Err(e);
                }
            };
            match tls.process_server_bytes(&chunk) {
                Ok(Some(client_fin)) => {
                    if let Err(e) = self.tcp_send(conn_id, &client_fin) {
                        let _ = self.tcp_close(conn_id);
                        return Err(e);
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    let _ = self.tcp_close(conn_id);
                    return Err(e);
                }
            }
        }

        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: CairnOS/0.1\r\n\r\n"
        );
        let enc_req = match tls.encrypt_app_data(req.as_bytes()) {
            Ok(r) => r,
            Err(e) => {
                let _ = self.tcp_close(conn_id);
                return Err(e);
            }
        };
        if let Err(e) = self.tcp_send(conn_id, &enc_req) {
            let _ = self.tcp_close(conn_id);
            return Err(e);
        }

        let mut response = Vec::new();
        // Flush any app-data bytes that arrived coalesced with the final handshake flight.
        if let Ok((app, closed)) = tls.process_app_bytes(&[]) {
            response.extend_from_slice(&app);
            if closed {
                if let Ok(cn) = tls.build_close_notify() {
                    let _ = self.tcp_send(conn_id, &cn);
                }
                let _ = self.tcp_close(conn_id);
                return Ok(response);
            }
        }

        loop {
            match self.tcp_recv(conn_id, max_polls, &mut yield_fn) {
                Ok(chunk) if chunk.is_empty() => break,
                Ok(chunk) => match tls.process_app_bytes(&chunk) {
                    Ok((app, closed)) => {
                        response.extend_from_slice(&app);
                        if closed {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = self.tcp_close(conn_id);
                        return Err(e);
                    }
                },
                Err(errno::ERR_TIMEOUT) if !response.is_empty() => break,
                Err(e) => {
                    let _ = self.tcp_close(conn_id);
                    return Err(e);
                }
            }
        }

        if tls.is_established() {
            if let Ok(cn) = tls.build_close_notify() {
                let _ = self.tcp_send(conn_id, &cn);
            }
        }
        let _ = self.tcp_close(conn_id);
        Ok(response)
    }
}
