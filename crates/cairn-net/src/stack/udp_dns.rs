//! UDP datagram send/receive and RFC 1035 DNS resolution over UDP for [`NetStack`].

use alloc::vec::Vec;

use cairn_abi::errno;

use crate::proto::{IP_PROTO_UDP, Ipv4Addr, encode_udp};
use crate::virtio_net::NetDevice;

use super::{DEFAULT_ARP_POLLS, NetStack};

pub(super) struct UdpDatagram {
    pub(super) dst_port: u16,
    pub(super) src_ip: Ipv4Addr,
    pub(super) src_port: u16,
    pub(super) payload: Vec<u8>,
}

impl<D: NetDevice> NetStack<D> {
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
}
