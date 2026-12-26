//! RFC 2131 DHCPv4 client handshake (`DISCOVER -> OFFER -> REQUEST -> ACK`) for [`NetStack`].

use cairn_abi::errno;

use crate::dhcp::{
    DHCP_ACK, DHCP_CLIENT_PORT, DHCP_NAK, DHCP_OFFER, DHCP_OP_BOOTREPLY, DHCP_SERVER_PORT,
    DhcpLease, encode_dhcp_discover, encode_dhcp_request, parse_dhcp_message,
};
use crate::proto::{IP_PROTO_UDP, Ipv4Addr, MAC_BROADCAST, encode_udp};
use crate::virtio_net::NetDevice;

use super::NetStack;

impl<D: NetDevice> NetStack<D> {
    fn send_dhcp_broadcast(&mut self, payload: &[u8]) -> Result<(), i64> {
        let udp = encode_udp(
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            DHCP_CLIENT_PORT,
            DHCP_SERVER_PORT,
            payload,
        );
        self.send_ipv4_frame_from(
            MAC_BROADCAST,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            IP_PROTO_UDP,
            &udp,
        )
    }

    /// Runs a full RFC 2131 DHCPv4 4-way acquisition handshake
    /// (`DISCOVER -> OFFER -> REQUEST -> ACK`) from `0.0.0.0:68` to `255.255.255.255:67`.
    ///
    /// On success, automatically applies the acquired [`DhcpLease`] to this stack's
    /// [`crate::NetConfig`] and returns the lease details.
    pub fn dhcp_acquire(
        &mut self,
        max_polls: usize,
        mut yield_fn: impl FnMut(),
    ) -> Result<DhcpLease, i64> {
        let mac = self.mac();
        let xid = self.next_dhcp_xid();

        // Discard any stale queued DHCP client datagrams before starting a new exchange.
        while self.udp_recv(DHCP_CLIENT_PORT).is_some() {}

        let discover = encode_dhcp_discover(xid, mac);
        self.send_dhcp_broadcast(&discover)?;

        let retry_interval = (max_polls / 4).max(16);
        let mut offer: Option<(crate::dhcp::DhcpMessage, Ipv4Addr)> = None;

        for attempt in 0..max_polls {
            let _ = self.poll_once()?;
            while let Some((src_ip, src_port, payload)) = self.udp_recv(DHCP_CLIENT_PORT) {
                if src_port != DHCP_SERVER_PORT {
                    continue;
                }
                let Some(msg) = parse_dhcp_message(&payload) else {
                    continue;
                };
                if msg.op == DHCP_OP_BOOTREPLY
                    && msg.xid == xid
                    && msg.chaddr == mac
                    && msg.msg_type == DHCP_OFFER
                    && msg.yiaddr != Ipv4Addr::UNSPECIFIED
                {
                    offer = Some((msg, src_ip));
                    break;
                }
            }
            if offer.is_some() {
                break;
            }
            if attempt > 0 && attempt % retry_interval == 0 {
                let _ = self.send_dhcp_broadcast(&discover);
            }
            yield_fn();
        }

        let Some((offer_msg, offer_src_ip)) = offer else {
            return Err(errno::ERR_TIMEOUT);
        };

        let offered_ip = offer_msg.yiaddr;
        let server_ip = offer_msg
            .server_id
            .or_else(|| (offer_msg.siaddr != Ipv4Addr::UNSPECIFIED).then_some(offer_msg.siaddr))
            .unwrap_or(offer_src_ip);

        let request = encode_dhcp_request(xid, mac, offered_ip, server_ip);
        self.send_dhcp_broadcast(&request)?;

        for attempt in 0..max_polls {
            let _ = self.poll_once()?;
            while let Some((src_ip, src_port, payload)) = self.udp_recv(DHCP_CLIENT_PORT) {
                if src_port != DHCP_SERVER_PORT {
                    continue;
                }
                let Some(msg) = parse_dhcp_message(&payload) else {
                    continue;
                };
                if msg.op != DHCP_OP_BOOTREPLY || msg.xid != xid || msg.chaddr != mac {
                    continue;
                }
                if msg.msg_type == DHCP_NAK {
                    return Err(errno::ERR_PERM);
                }
                if msg.msg_type == DHCP_ACK {
                    let lease = msg
                        .to_lease(Some(&offer_msg), src_ip)
                        .ok_or(errno::ERR_INVAL)?;
                    self.set_config(lease.to_net_config());
                    return Ok(lease);
                }
            }
            if attempt > 0 && attempt % retry_interval == 0 {
                let _ = self.send_dhcp_broadcast(&request);
            }
            yield_fn();
        }

        Err(errno::ERR_TIMEOUT)
    }
}
