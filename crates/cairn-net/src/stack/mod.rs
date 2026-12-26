//! Userspace Ethernet / ARP / IPv4 / ICMP / UDP / TCP network stack (`NetStack`).

mod arp_icmp;
mod http;
mod tcp;
mod udp_dns;
#[cfg(test)]
mod tests;

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::proto::{
    ARP_OP_REPLY, ARP_OP_REQUEST, ArpPacket, ETH_ARP, ETH_IPV4, EthHeader, ICMP_ECHO_REPLY,
    ICMP_ECHO_REQUEST, IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, Ipv4Addr, MAC_BROADCAST,
    NetConfig, encode_eth, encode_icmp_echo, encode_ipv4, parse_icmp_echo, parse_ipv4, parse_tcp,
    parse_udp,
};
use crate::virtio_net::NetDevice;

pub use tcp::TcpState;

use tcp::TcpConn;
use udp_dns::UdpDatagram;

const RX_SCRATCH_LEN: usize = 2048;
const MAX_UDP_INBOX: usize = 64;
const MAX_ICMP_REPLIES: usize = 32;
const DEFAULT_ARP_POLLS: usize = 1024;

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

    /// Polls the underlying [`NetDevice`] for a single incoming Ethernet frame and
    /// processes ARP, IPv4, ICMP, UDP, TCP state transitions, and TCP retransmission timers.
    ///
    /// Returns `Ok(true)` if a frame was received and processed, or `Ok(false)` if idle.
    pub fn poll_once(&mut self) -> Result<bool, i64> {
        let mut buf = [0u8; RX_SCRATCH_LEN];
        let Some(len) = self.device.recv_frame(&mut buf)? else {
            self.tcp_retransmit_tick();
            return Ok(false);
        };
        let frame = &buf[..len];
        let Some((eth, eth_payload)) = EthHeader::parse(frame) else {
            self.tcp_retransmit_tick();
            return Ok(true);
        };

        let our_mac = self.mac();
        if eth.dst != our_mac && eth.dst != MAC_BROADCAST {
            self.tcp_retransmit_tick();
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
                if let Some((ip, ip_payload)) = parse_ipv4(eth_payload) {
                    if self.config.ip.same_subnet(ip.src, self.config.mask) {
                        self.arp_insert(ip.src, eth.src);
                    }
                    if ip.dst == self.config.ip || ip.dst == Ipv4Addr::BROADCAST {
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

        self.tcp_retransmit_tick();
        Ok(true)
    }
}
