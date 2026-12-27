//! Dual-stack UDP datagram send/receive (IPv4 + IPv6) and RFC 1035 / RFC 3596 DNS
//! resolution (`A` and `AAAA`) over UDP for [`NetStack`].

use alloc::vec::Vec;

use cairn_abi::errno;

use crate::ipv6::{IPV6_NEXT_UDP, Ipv6Addr, encode_udp_v6};
use crate::proto::{IP_PROTO_UDP, IpAddr, Ipv4Addr, encode_udp};
use crate::virtio_net::NetDevice;

use super::{DEFAULT_ARP_POLLS, NetStack};

pub(super) struct UdpDatagram {
    pub(super) dst_port: u16,
    pub(super) src_ip: IpAddr,
    pub(super) src_port: u16,
    pub(super) payload: Vec<u8>,
}

impl<D: NetDevice> NetStack<D> {
    /// Sends an IPv4 UDP datagram from `src_port` to `(dst_ip, dst_port)`.
    pub fn udp_send(
        &mut self,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        src_port: u16,
        payload: &[u8],
        mut yield_fn: impl FnMut(),
    ) -> Result<(), i64> {
        let dst_mac = self.resolve_arp(dst_ip, DEFAULT_ARP_POLLS, &mut yield_fn)?;
        let src_ip = if dst_ip == Ipv4Addr::LOCALHOST {
            Ipv4Addr::LOCALHOST
        } else {
            self.config.ip
        };
        let udp = encode_udp(src_ip, dst_ip, src_port, dst_port, payload);
        self.send_ipv4_frame_from(dst_mac, src_ip, dst_ip, IP_PROTO_UDP, &udp)
    }

    /// Sends an IPv6 UDP datagram from `src_port` to `(dst_ip, dst_port)` (including `::1` loopback).
    pub fn udp6_send(
        &mut self,
        dst_ip: Ipv6Addr,
        dst_port: u16,
        src_port: u16,
        payload: &[u8],
        mut yield_fn: impl FnMut(),
    ) -> Result<(), i64> {
        let dst_mac = self.resolve_ndp(dst_ip, DEFAULT_ARP_POLLS, &mut yield_fn)?;
        let src_ip = self.select_ipv6_src(dst_ip);
        let udp = encode_udp_v6(src_ip, dst_ip, src_port, dst_port, payload);
        self.send_ipv6_frame_from(dst_mac, src_ip, dst_ip, IPV6_NEXT_UDP, 64, &udp)
    }

    /// Sends a dual-stack UDP datagram (IPv4 or IPv6) from `src_port` to `(dst_ip, dst_port)`.
    pub fn udp_send_ip(
        &mut self,
        dst_ip: IpAddr,
        dst_port: u16,
        src_port: u16,
        payload: &[u8],
        yield_fn: impl FnMut(),
    ) -> Result<(), i64> {
        match dst_ip {
            IpAddr::V4(b) => self.udp_send(Ipv4Addr(b), dst_port, src_port, payload, yield_fn),
            IpAddr::V6(b) => self.udp6_send(Ipv6Addr(b), dst_port, src_port, payload, yield_fn),
        }
    }

    /// Pops the next received IPv4 UDP datagram addressed to `port`, returning
    /// `(src_ip, src_port, payload)`.
    pub fn udp_recv(&mut self, port: u16) -> Option<(Ipv4Addr, u16, Vec<u8>)> {
        let pos = self
            .udp_inbox
            .iter()
            .position(|d| d.dst_port == port && d.src_ip.is_v4())?;
        let dgram = self.udp_inbox.remove(pos)?;
        let src_ip = dgram.src_ip.as_v4()?;
        Some((src_ip, dgram.src_port, dgram.payload))
    }

    /// Pops the next received IPv6 UDP datagram addressed to `port`, returning
    /// `(src_ip, src_port, payload)`.
    pub fn udp6_recv(&mut self, port: u16) -> Option<(Ipv6Addr, u16, Vec<u8>)> {
        let pos = self
            .udp_inbox
            .iter()
            .position(|d| d.dst_port == port && d.src_ip.is_v6())?;
        let dgram = self.udp_inbox.remove(pos)?;
        let src_ip = dgram.src_ip.as_v6()?;
        Some((src_ip, dgram.src_port, dgram.payload))
    }

    /// Pops the next received IPv4 or IPv6 UDP datagram addressed to `port`, returning
    /// `(src_ip, src_port, payload)`.
    pub fn udp_recv_ip(&mut self, port: u16) -> Option<(IpAddr, u16, Vec<u8>)> {
        let pos = self.udp_inbox.iter().position(|d| d.dst_port == port)?;
        let dgram = self.udp_inbox.remove(pos)?;
        Some((dgram.src_ip, dgram.src_port, dgram.payload))
    }

    /// Resolves `hostname` to an IPv4 address using RFC 1035 DNS (`QTYPE = A`) over UDP port 53
    /// to `server` (typically `Ipv4Addr::QEMU_DNS` = `10.0.2.3`).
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

    /// Resolves `hostname` to an IPv6 address using RFC 3596 DNS (`QTYPE = AAAA`) over UDP
    /// port 53 to `server` (IPv4 or IPv6 DNS server).
    ///
    /// Direct IPv6 literals (e.g. `"::1"` or `"2001:db8::1"`) are returned immediately.
    pub fn dns_resolve_aaaa(
        &mut self,
        server: IpAddr,
        hostname: &str,
        max_polls: usize,
        mut delay_fn: impl FnMut(),
    ) -> Result<Ipv6Addr, i64> {
        if let Some(ip) = Ipv6Addr::parse(hostname) {
            return Ok(ip);
        }

        let txid = self.next_dns_id();
        let query = crate::dns::encode_dns_aaaa_query(txid, hostname)?;
        let local_port = self.alloc_ephemeral_port();

        self.udp_send_ip(server, crate::dns::DNS_PORT, local_port, &query, &mut delay_fn)?;

        let retry_interval = (max_polls / 4).max(32);
        for attempt in 0..max_polls {
            let _ = self.poll_once()?;
            while let Some((src_ip, src_port, payload)) = self.udp_recv_ip(local_port) {
                if src_ip == server && src_port == crate::dns::DNS_PORT && payload.len() >= 2 {
                    let resp_id = u16::from_be_bytes([payload[0], payload[1]]);
                    if resp_id != txid {
                        continue;
                    }
                    let addrs = crate::dns::parse_dns_aaaa(&payload, txid)?;
                    return addrs.first().copied().ok_or(errno::ERR_INVAL);
                }
            }
            if attempt > 0 && attempt % retry_interval == 0 {
                let _ = self.udp_send_ip(
                    server,
                    crate::dns::DNS_PORT,
                    local_port,
                    &query,
                    &mut delay_fn,
                );
            }
            delay_fn();
        }

        Err(errno::ERR_TIMEOUT)
    }

    /// Dual-stack DNS resolution (`AAAA` preferred when available, falling back to `A`).
    ///
    /// Direct IPv4 or IPv6 literals are returned immediately without transmitting UDP packets.
    pub fn dns_resolve_dual(
        &mut self,
        server: IpAddr,
        hostname: &str,
        max_polls: usize,
        mut delay_fn: impl FnMut(),
    ) -> Result<IpAddr, i64> {
        if let Some(ip) = IpAddr::parse(hostname) {
            return Ok(ip);
        }
        if let Ok(v6) = self.dns_resolve_aaaa(server, hostname, max_polls, &mut delay_fn) {
            return Ok(IpAddr::V6(v6.0));
        }
        match server {
            IpAddr::V4(b) => self
                .dns_resolve(Ipv4Addr(b), hostname, max_polls, delay_fn)
                .map(|v4| IpAddr::V4(v4.0)),
            IpAddr::V6(_) => {
                // Send an A query over IPv6 DNS server.
                let txid = self.next_dns_id();
                let query = crate::dns::encode_dns_query(txid, hostname)?;
                let local_port = self.alloc_ephemeral_port();
                self.udp_send_ip(server, crate::dns::DNS_PORT, local_port, &query, &mut delay_fn)?;
                let retry_interval = (max_polls / 4).max(32);
                for attempt in 0..max_polls {
                    let _ = self.poll_once()?;
                    while let Some((src_ip, src_port, payload)) = self.udp_recv_ip(local_port) {
                        if src_ip == server && src_port == crate::dns::DNS_PORT && payload.len() >= 2
                        {
                            let resp_id = u16::from_be_bytes([payload[0], payload[1]]);
                            if resp_id != txid {
                                continue;
                            }
                            let addrs = crate::dns::parse_dns_response(&payload, txid)?;
                            return addrs
                                .first()
                                .copied()
                                .map(|v4| IpAddr::V4(v4.0))
                                .ok_or(errno::ERR_INVAL);
                        }
                    }
                    if attempt > 0 && attempt % retry_interval == 0 {
                        let _ = self.udp_send_ip(
                            server,
                            crate::dns::DNS_PORT,
                            local_port,
                            &query,
                            &mut delay_fn,
                        );
                    }
                    delay_fn();
                }
                Err(errno::ERR_TIMEOUT)
            }
        }
    }
}
