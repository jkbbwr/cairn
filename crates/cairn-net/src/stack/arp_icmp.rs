//! ARP cache management, next-hop MAC resolution, and ICMP Echo (`ping`) for [`NetStack`].

use cairn_abi::errno;

use crate::proto::{
    ARP_OP_REQUEST, ArpPacket, ETH_ARP, ICMP_ECHO_REQUEST, IP_PROTO_ICMP, Ipv4Addr, MAC_BROADCAST,
    encode_eth, encode_icmp_echo,
};
use crate::virtio_net::NetDevice;

use super::{MAX_ARP_ENTRIES, MAX_ARP_PENDING, NetStack};

impl<D: NetDevice> NetStack<D> {
    /// Looks up a cached MAC address for `ip` in the ARP table.
    pub fn arp_lookup(&self, ip: Ipv4Addr) -> Option<[u8; 6]> {
        self.arp_table
            .iter()
            .find(|(entry_ip, _)| *entry_ip == ip)
            .map(|(_, mac)| *mac)
    }

    /// Returns the number of entries currently stored in the bounded ARP table.
    #[inline]
    pub fn arp_len(&self) -> usize {
        self.arp_table.len()
    }

    /// Inserts or updates an `(ip, mac)` entry in the bounded ARP table (max 64 entries
    /// with oldest-entry FIFO eviction).
    pub fn arp_insert(&mut self, ip: Ipv4Addr, mac: [u8; 6]) {
        if ip == Ipv4Addr::UNSPECIFIED
            || ip == Ipv4Addr::BROADCAST
            || mac == [0; 6]
            || (mac[0] & 1) != 0
        {
            return;
        }
        if let Some((_, existing)) = self.arp_table.iter_mut().find(|(k, _)| *k == ip) {
            *existing = mac;
        } else {
            if self.arp_table.len() >= MAX_ARP_ENTRIES {
                self.arp_table.pop_front();
            }
            self.arp_table.push_back((ip, mac));
        }
    }

    fn record_pending_arp(&mut self, target_ip: Ipv4Addr) {
        if self.arp_pending.iter().any(|&ip| ip == target_ip) {
            return;
        }
        if self.arp_pending.len() >= MAX_ARP_PENDING {
            self.arp_pending.pop_front();
        }
        self.arp_pending.push_back(target_ip);
    }

    fn send_arp_request(&mut self, target_ip: Ipv4Addr) -> Result<(), i64> {
        self.record_pending_arp(target_ip);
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
        if self.is_local_loopback(target_ip) {
            return Ok(self.mac());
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

        if let Some(pos) = self.arp_pending.iter().position(|&ip| ip == next_hop) {
            self.arp_pending.remove(pos);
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
}
