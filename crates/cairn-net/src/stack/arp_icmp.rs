//! ARP cache management, IPv6 NDP neighbor cache & router solicitation, next-hop MAC
//! resolution, and ICMP/ICMPv6 Echo (`ping` / `ping6`) for [`NetStack`].

use cairn_abi::errno;

use crate::ipv6::{
    ICMPV6_ECHO_REQUEST, IPV6_NEXT_ICMPV6, Ipv6Addr, encode_icmpv6_echo,
    encode_neighbor_solicitation, encode_router_solicitation,
};
use crate::proto::{
    ARP_OP_REQUEST, ArpPacket, ETH_ARP, ICMP_ECHO_REQUEST, IP_PROTO_ICMP, Ipv4Addr, MAC_BROADCAST,
    encode_eth, encode_icmp_echo,
};
use crate::virtio_net::NetDevice;

use super::{MAX_ARP_ENTRIES, MAX_ARP_PENDING, MAX_NDP_ENTRIES, MAX_NDP_PENDING, NetStack};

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

    // --- IPv6 Neighbor Discovery (NDP) & ICMPv6 Echo ---

    /// Looks up a cached MAC address for `ip` in the IPv6 NDP neighbor cache.
    pub fn ndp_lookup(&self, ip: Ipv6Addr) -> Option<[u8; 6]> {
        self.ndp_table
            .iter()
            .find(|(entry_ip, _)| *entry_ip == ip)
            .map(|(_, mac)| *mac)
    }

    /// Returns the number of entries currently stored in the bounded IPv6 NDP neighbor cache.
    #[inline]
    pub fn ndp_len(&self) -> usize {
        self.ndp_table.len()
    }

    /// Inserts or updates an `(ip, mac)` entry in the bounded IPv6 NDP neighbor cache
    /// (max 64 entries with oldest-entry FIFO eviction).
    pub fn ndp_insert(&mut self, ip: Ipv6Addr, mac: [u8; 6]) {
        if ip.is_unspecified() || ip.is_multicast() || mac == [0; 6] || (mac[0] & 1) != 0 {
            return;
        }
        if let Some((_, existing)) = self.ndp_table.iter_mut().find(|(k, _)| *k == ip) {
            *existing = mac;
        } else {
            if self.ndp_table.len() >= MAX_NDP_ENTRIES {
                self.ndp_table.pop_front();
            }
            self.ndp_table.push_back((ip, mac));
        }
    }

    fn record_pending_ndp(&mut self, target_ip: Ipv6Addr) {
        if self.ndp_pending.iter().any(|&ip| ip == target_ip) {
            return;
        }
        if self.ndp_pending.len() >= MAX_NDP_PENDING {
            self.ndp_pending.pop_front();
        }
        self.ndp_pending.push_back(target_ip);
    }

    fn send_neighbor_solicitation(&mut self, target_ip: Ipv6Addr) -> Result<(), i64> {
        self.record_pending_ndp(target_ip);
        let src_ip = self.select_ipv6_src(target_ip);
        let sn_mcast = target_ip.solicited_node_multicast();
        let dst_mac = sn_mcast.multicast_mac();
        let ns = encode_neighbor_solicitation(src_ip, sn_mcast, target_ip, Some(self.mac()));
        self.send_ipv6_frame_from(dst_mac, src_ip, sn_mcast, IPV6_NEXT_ICMPV6, 255, &ns)
    }

    /// Sends an NDP Router Solicitation (ICMPv6 type 133) to `ff02::2` (`ALL_ROUTERS_MULTICAST`).
    pub fn send_router_solicitation(&mut self) -> Result<(), i64> {
        let src_ip = self.ipv6_link_local;
        let dst_ip = Ipv6Addr::ALL_ROUTERS_MULTICAST;
        let dst_mac = dst_ip.multicast_mac();
        let rs = encode_router_solicitation(src_ip, dst_ip, Some(self.mac()));
        self.send_ipv6_frame_from(dst_mac, src_ip, dst_ip, IPV6_NEXT_ICMPV6, 255, &rs)
    }

    /// Determines the on-link IPv6 next hop for reaching `target_ip`.
    fn ipv6_next_hop(&self, target_ip: Ipv6Addr) -> Ipv6Addr {
        if target_ip.is_link_local() {
            return target_ip;
        }
        if let Some(global) = self.ipv6_global
            && global.same_prefix64(target_ip)
        {
            return target_ip;
        }
        if let Some((router_ip, _)) = self.ipv6_router {
            return router_ip;
        }
        target_ip
    }

    /// Resolves the next-hop Ethernet MAC address for IPv6 `target_ip` via NDP Neighbor
    /// Solicitation/Advertisement, polling up to `max_polls`.
    pub fn resolve_ndp(
        &mut self,
        target_ip: Ipv6Addr,
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<[u8; 6], i64> {
        if target_ip.is_multicast() {
            return Ok(target_ip.multicast_mac());
        }
        if self.is_local_ipv6(target_ip) {
            return Ok(self.mac());
        }
        let next_hop = self.ipv6_next_hop(target_ip);
        if let Some(mac) = self.ndp_lookup(next_hop) {
            return Ok(mac);
        }
        if let Some((router_ip, router_mac)) = self.ipv6_router
            && next_hop == router_ip
        {
            return Ok(router_mac);
        }

        self.send_neighbor_solicitation(next_hop)?;
        let retry_interval = (max_polls / 4).max(16);

        for attempt in 0..max_polls {
            let _ = self.poll_once()?;
            if let Some(mac) = self.ndp_lookup(next_hop) {
                return Ok(mac);
            }
            if attempt > 0 && attempt % retry_interval == 0 {
                let _ = self.send_neighbor_solicitation(next_hop);
            }
            yield_fn();
        }

        if let Some(pos) = self.ndp_pending.iter().position(|&ip| ip == next_hop) {
            self.ndp_pending.remove(pos);
        }
        Err(errno::ERR_TIMEOUT)
    }

    /// Sends an ICMPv6 Echo Request (`seq`) to IPv6 `dst` and waits for the matching Echo Reply.
    /// Returns `Ok(seq)` on success.
    pub fn ping6(
        &mut self,
        dst: Ipv6Addr,
        seq: u16,
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<u16, i64> {
        let dst_mac = self.resolve_ndp(dst, max_polls, &mut yield_fn)?;
        let src = self.select_ipv6_src(dst);
        let id = self.icmp_id;
        let icmp6 = encode_icmpv6_echo(src, dst, ICMPV6_ECHO_REQUEST, id, seq, b"cairn-ping6");
        self.send_ipv6_frame_from(dst_mac, src, dst, IPV6_NEXT_ICMPV6, 64, &icmp6)?;

        for _ in 0..max_polls {
            let _ = self.poll_once()?;
            if let Some(pos) = self
                .icmpv6_replies
                .iter()
                .position(|&(r_src, r_id, r_seq)| r_src == dst && r_id == id && r_seq == seq)
            {
                self.icmpv6_replies.remove(pos);
                return Ok(seq);
            }
            yield_fn();
        }

        Err(errno::ERR_TIMEOUT)
    }
}
